package config

import (
	"os"
	"reflect"

	"github.com/samber/lo"

	"go.uber.org/zap"

	"github.com/mitchellh/mapstructure"
	"github.com/pkg/errors"
	"gopkg.in/yaml.v3"
)

var (
	ErrMapStructureDecode = errors.New("MapStructureDecode function failed")
	ErrInconsistentLabels = errors.New("Extra Prometheus labels found without defaults set")
)

// loadDefaultConfigMap returns the config file which is embedded in the binary
// and sets defaults.
func loadDefaultConfigMap() map[string]interface{} {
	// The embedded defaults are tested to parse.
	return lo.Must(loadConfigMap(DefaultConfigFile()))
}

// loadConfigMap unmarshals config bytes into the map for mapstructure.
func loadConfigMap(configBytes []byte) (map[string]interface{}, error) {
	// Load the default config to setup the defaults
	configMap := make(map[string]interface{})
	err := yaml.Unmarshal(configBytes, configMap)
	if err != nil {
		return configMap, errors.Wrapf(err, "loadConfigMap: yaml unmarshalling failed")
	}

	return configMap, nil
}

// configMapMerge merges config maps right-to-left. Maps and nested maps
// are merged key-by-key, but lists will be replaced.
func configMapMerge(left, right map[string]interface{}) {
	for k, leftValue := range left {
		// left key does not exist in right map
		rightValue, ok := right[k]
		if !ok {
			right[k] = leftValue
			continue
		}
		// Merge maps on both sides key by key; otherwise keep the right.
		rightMap, rightIsMap := rightValue.(map[string]interface{})
		leftMap, leftIsMap := leftValue.(map[string]interface{})
		if rightIsMap && leftIsMap {
			configMapMerge(leftMap, rightMap)
		}
	}
}

// Decoder returns the decoder for config maps.
//
//nolint:exhaustruct
func Decoder(target interface{}, allowUnused bool) (*mapstructure.Decoder, error) {
	decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		ErrorUnused: !allowUnused,
		DecodeHook:  mapstructure.ComposeDecodeHookFunc(MapStructureDecodeHookFunc(), mapstructure.TextUnmarshallerHookFunc()),
		Result:      target,
	})
	if err != nil {
		return nil, errors.Wrap(err, "Load: BUG - decoder configuration rejected")
	}
	return decoder, nil
}

// decode decodes a config map into a new Config.
func decode(configMap map[string]interface{}, allowUnused bool) (*Config, error) {
	cfg := new(Config)
	// A *Config is always a valid decoder target.
	if err := lo.Must(Decoder(cfg, allowUnused)).Decode(configMap); err != nil {
		return nil, errors.Wrap(err, "config map decoding failed")
	}
	return cfg, nil
}

// LoadAndSanitizeConfig is used purely for displaying the config to users. It removes
// sensitive keys from the config and provides a reserialized YAML view of it.
func LoadAndSanitizeConfig(configData []byte) (string, error) {
	// note: this is a separate decoding, so it's safe to edit this map when sanitizing.
	configMap, err := loadConfigMap(configData)
	if err != nil {
		return "", errors.Wrap(err, "LoadAndSanitizeConfig: failed")
	}

	sanitizeConfigMap(configMap)

	// A map YAML decoded always encodes again.
	return string(lo.Must(yaml.Marshal(configMap))), nil
}

// Load loads a configuration file from the supplied bytes.
//
//nolint:funlen,cyclop
func Load(configData []byte) (*Config, error) {
	defaultMap := loadDefaultConfigMap()
	configMap, err := loadConfigMap(configData)
	if err != nil {
		return nil, errors.Wrap(err, "Load: failed")
	}

	// An empty section means its defaults, as a missing one does.
	dropNilValues(configMap)

	// Merge default configuration into the configMap
	configMapMerge(defaultMap, configMap)

	// Do an initial decode to detect any unused key errors
	if _, err := decode(configMap, false); err != nil {
		return nil, errors.Wrap(err, "Load")
	}

	// Merge host defaults to all hosts, and host service defaults to all
	// services. The first decode has checked the sections' types, but not
	// that list entries have values.
	hostDefaults, _ := configMap["host_defaults"].(map[string]interface{})
	hosts, _ := configMap["hosts"].([]interface{})
	for hostIdx, hostIntf := range hosts {
		host, ok := hostIntf.(map[string]interface{})
		if !ok {
			return nil, errors.Wrapf(ErrInvalidConfig, "hosts entry %d is empty", hostIdx+1)
		}
		configMapMerge(hostDefaults, host)

		hostServiceDefaults, _ := host["service_defaults"].(map[string]interface{})
		for _, checkType := range []string{"basic_checks", "challenge_response_checks", "http_checks"} {
			services, _ := host[checkType].([]interface{})
			for serviceIdx, serviceIntf := range services {
				service, ok := serviceIntf.(map[string]interface{})
				if !ok {
					return nil, errors.Wrapf(ErrInvalidConfig, "%v: %s entry %d is empty", host["hostname"], checkType, serviceIdx+1)
				}
				configMapMerge(hostServiceDefaults, service)
			}
		}
	}

	// Do the decode after inheritance and allow unused key errors. The first
	// pass has checked every value, and merging only copies values to keys of
	// the same type, so this decode can't fail.
	cfg := lo.Must(decode(configMap, true))

	if err := checkLabels(cfg); err != nil {
		return nil, err
	}

	if err := validate(cfg); err != nil {
		return nil, errors.Wrap(err, "Load")
	}

	return cfg, nil
}

// checkLabels checks that every extra label has a default: the Prometheus
// metrics need the same label names on every series.
func checkLabels(cfg *Config) error {
	hostDefaultKeys := lo.Keys(cfg.HostDefault.ExtraLabels)
	serviceDefaultKeys := lo.Union(hostDefaultKeys, lo.Keys(cfg.HostDefault.ServiceDefaults.ExtraLabels))

	check := func(allowed []string, labels map[string]string, where string, host *HostConfig) error {
		if _, undefined := lo.Difference(allowed, lo.Keys(labels)); len(undefined) > 0 {
			zap.L().Error("Extra keys must have default values from "+where+", and this host has more than allowed",
				zap.Strings("allowed_keys", allowed),
				zap.Strings("undefined_keys", undefined),
				zap.String("hostname", host.Hostname))
			return errors.Wrapf(ErrInconsistentLabels, "Load: undefined labels found for host: %v", host.Hostname)
		}
		return nil
	}

	for _, host := range cfg.Hosts {
		if err := check(hostDefaultKeys, host.ExtraLabels, "host_defaults", host); err != nil {
			return err
		}
		if err := check(serviceDefaultKeys, host.ServiceDefaults.ExtraLabels, "host_defaults.service_defaults", host); err != nil {
			return err
		}
		var serviceLabels []map[string]string
		for _, svc := range host.BasicChecks {
			serviceLabels = append(serviceLabels, svc.ExtraLabels)
		}
		for _, svc := range host.ChallengeResponseChecks {
			serviceLabels = append(serviceLabels, svc.ExtraLabels)
		}
		for _, svc := range host.HTTPChecks {
			serviceLabels = append(serviceLabels, svc.ExtraLabels)
		}
		for _, labels := range serviceLabels {
			if err := check(serviceDefaultKeys, labels, "host_defaults.service_defaults", host); err != nil {
				return err
			}
		}
	}
	return nil
}

func LoadFromFile(filename string) (*Config, error) {
	content, err := os.ReadFile(filename)
	if err != nil {
		return nil, errors.Wrapf(err, "LoadFromFile failed: %s", filename)
	}
	return Load(content)
}

// MapStructureDecoder is detected by MapStructureDecodeHookFunc to allow a type
// to decode itself.
type MapStructureDecoder interface {
	MapStructureDecode(interface{}) error
}

// MapStructureDecodeHookFunc returns a DecodeHookFunc that applies
// output to the UnmarshalYAML function, when the target type
// implements the yaml.Unmarshaller interface.
func MapStructureDecodeHookFunc() mapstructure.DecodeHookFuncType {
	return func(
		f reflect.Type,
		t reflect.Type,
		data interface{}) (interface{}, error) {
		result := reflect.New(t).Interface()
		unmarshaller, ok := result.(MapStructureDecoder)
		if !ok {
			return data, nil
		}
		if err := unmarshaller.MapStructureDecode(data); err != nil {
			return nil, errors.Wrapf(err, "MapStructureDecode function returned error")
		}
		return result, nil
	}
}
