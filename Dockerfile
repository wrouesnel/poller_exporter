# Dockerfile for building the containerized poller_exporter.
# Builds on the host platform and cross-compiles for the target, so multi-arch
# builds don't run the Go toolchain under emulation. The image is Docker Hub's
# golang, through mirror.gcr.io, as Docker Hub rate-limits CI's anonymous pulls.
# Pinned by digest as well as tag; Dependabot updates both.
FROM --platform=$BUILDPLATFORM mirror.gcr.io/library/golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build

ARG TARGETOS
ARG TARGETARCH

WORKDIR /workdir
COPY go.mod go.sum ./
RUN go mod download

COPY ./ /workdir/
RUN go run mage.go releaseBin "${TARGETOS}-${TARGETARCH}" \
    && cp bin/*_"${TARGETOS}-${TARGETARCH}"/poller_exporter /workdir/poller_exporter.out

FROM scratch

LABEL org.opencontainers.image.authors="Will Rouesnel <wrouesnel@wrouesnel.com>"
EXPOSE 9115

ENV PATH=/bin
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /workdir/poller_exporter.out /bin/poller_exporter
COPY ./poller_exporter.yml /poller_exporter.yml

ENTRYPOINT ["/bin/poller_exporter"]
CMD ["--log-format=json"]
