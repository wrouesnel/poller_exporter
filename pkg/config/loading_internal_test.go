package config

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestInvalidYAML(t *testing.T) {
	t.Parallel()
	if _, err := Load([]byte("hosts: [")); err == nil {
		t.Error("Load accepted invalid YAML")
	}
	if _, err := LoadAndSanitizeConfig([]byte("hosts: [")); err == nil {
		t.Error("LoadAndSanitizeConfig accepted invalid YAML")
	}
}

func TestDecoderNeedsPointer(t *testing.T) {
	t.Parallel()
	if _, err := Decoder(Config{}, false); err == nil {
		t.Error("Decoder accepted a non-pointer target")
	}
}

func TestEmptyListEntries(t *testing.T) {
	t.Parallel()
	for _, yml := range []string{
		"hosts:\n-\n",
		"hosts:\n- hostname: a\n-\n",
		"hosts:\n- hostname: a\n  basic_checks:\n  -\n",
		"hosts:\n- hostname: a\n  challenge_response_checks:\n  -\n",
		"hosts:\n- hostname: a\n  http_checks:\n  - {name: b, port: 1}\n  -\n",
	} {
		_, err := Load([]byte(yml))
		if !errors.Is(err, ErrInvalidConfig) || !strings.Contains(err.Error(), "is empty") {
			t.Errorf("%q: %v", yml, err)
		}
	}
}

func TestExtraLabelsNeedDefaults(t *testing.T) {
	t.Parallel()
	const defaults = `
host_defaults:
  extra_labels: {site: ""}
  service_defaults:
    extra_labels: {team: ""}
`
	ok := defaults + `
hosts:
- hostname: a
  extra_labels: {site: x}
  service_defaults: {extra_labels: {team: y}}
  basic_checks: [{name: b, port: 1, extra_labels: {site: x, team: y}}]
`
	if _, err := Load([]byte(ok)); err != nil {
		t.Fatalf("labels with defaults: %v", err)
	}
	for where, yml := range map[string]string{
		"host":             "hosts:\n- hostname: a\n  extra_labels: {rack: x}\n",
		"service_defaults": "hosts:\n- hostname: a\n  service_defaults: {extra_labels: {rack: x}}\n",
		"basic check":      "hosts:\n- hostname: a\n  basic_checks: [{name: b, port: 1, extra_labels: {rack: x}}]\n",
		"challenge check":  "hosts:\n- hostname: a\n  challenge_response_checks: [{name: b, port: 1, response: x, extra_labels: {rack: x}}]\n",
		"http check":       "hosts:\n- hostname: a\n  http_checks: [{name: b, port: 1, extra_labels: {rack: x}}]\n",
	} {
		if _, err := Load([]byte(defaults + yml)); !errors.Is(err, ErrInconsistentLabels) {
			t.Errorf("%s label without a default: %v", where, err)
		}
	}
}

func TestLoadFromFile(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("hosts:\n- hostname: a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path)
	if err != nil || len(cfg.Hosts) != 1 || cfg.Hosts[0].Hostname != "a" {
		t.Errorf("LoadFromFile: %v", err)
	}
	if _, err := LoadFromFile(path + ".missing"); err == nil {
		t.Error("missing file loaded")
	}
}

// A type's own decoder rejecting a value fails the load.
func TestDecodeHookErrors(t *testing.T) {
	t.Parallel()
	if _, err := Load([]byte("host_defaults:\n  service_defaults:\n    tls_cacerts: 5\n")); err == nil {
		t.Error("tls_cacerts: 5 accepted")
	}
}

func TestConfigMapMerge(t *testing.T) {
	t.Parallel()
	left := map[string]interface{}{
		"scalar": "default",
		"map":    map[string]interface{}{"a": 1, "b": 2},
		"list":   []interface{}{1, 2},
		"other":  "only on the left",
	}
	right := map[string]interface{}{
		"scalar": map[string]interface{}{"x": 1}, // a map over a scalar default stays as is
		"map":    map[string]interface{}{"b": 3},
		"list":   []interface{}{9},
	}
	configMapMerge(left, right)
	want := map[string]interface{}{
		"scalar": map[string]interface{}{"x": 1},
		"map":    map[string]interface{}{"a": 1, "b": 3},
		"list":   []interface{}{9},
		"other":  "only on the left",
	}
	if !reflect.DeepEqual(right, want) {
		t.Errorf("merged to %v, want %v", right, want)
	}
}
