# syntax=docker/dockerfile:1.7
# CtrlAltDek container images (development and test). Base images are pinned by
# multi-arch index digest; update them deliberately together with the tag comment.
#
# Targets:
#   app      minimal runtime image for fixture and explicit local-vault workflows
#   keyring  Go toolchain + private D-Bus session + ephemeral GNOME Keyring for
#            OS-vault and disk-store tests (Debian bookworm)
#   keyring-ubuntu  the same on Ubuntu 24.04

# golang:1.27.5-bookworm
ARG GO_IMAGE=golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f
# debian:bookworm-slim
ARG RUNTIME_IMAGE=debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
# ubuntu:24.04
ARG UBUNTU_IMAGE=ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY research/copilot-adapter/go.mod research/copilot-adapter/go.sum ./research/copilot-adapter/
RUN go mod download && go mod verify
COPY . .
ARG VERSION=0.0.0-dev
ARG COMMIT=
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false \
      -ldflags "-s -w -X github.com/ctrlaltdek/ctrlaltdek/internal/version.Version=${VERSION} -X github.com/ctrlaltdek/ctrlaltdek/internal/version.Commit=${COMMIT}" \
      -o /out/ctrlaltdek ./cmd/ctrlaltdek

FROM ${RUNTIME_IMAGE} AS app
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home --home-dir /home/cad cad \
 && mkdir -p /shared /var/lib/ctrlaltdek \
 && chown cad:cad /shared /var/lib/ctrlaltdek \
 && chmod 0700 /shared /var/lib/ctrlaltdek
COPY --from=build /out/ctrlaltdek /usr/local/bin/ctrlaltdek
USER cad
WORKDIR /home/cad
EXPOSE 7317
HEALTHCHECK --interval=10s --timeout=3s CMD ["ctrlaltdek", "version"]
ENTRYPOINT ["ctrlaltdek"]
CMD ["serve", "--listen", "0.0.0.0:7317", "--allow-nonloopback"]

FROM ${GO_IMAGE} AS keyring
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnome-keyring dbus libsecret-tools curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --create-home --home-dir /home/cad cad
COPY deploy/container/keyring-entrypoint.sh /usr/local/bin/keyring-entrypoint
USER cad
ENV GOPATH=/home/cad/go GOCACHE=/home/cad/.cache/go-build GOFLAGS=-mod=readonly
WORKDIR /src
COPY --chown=cad:cad go.mod go.sum ./
COPY --chown=cad:cad research/copilot-adapter/go.mod research/copilot-adapter/go.sum ./research/copilot-adapter/
RUN go mod download && go mod verify
COPY --chown=cad:cad . .
EXPOSE 7317
ENTRYPOINT ["/usr/local/bin/keyring-entrypoint"]
CMD ["sh", "scripts/keyring-check.sh"]

FROM ${UBUNTU_IMAGE} AS keyring-ubuntu
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnome-keyring dbus libsecret-tools curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/go /usr/local/go
ENV PATH=/usr/local/go/bin:$PATH
RUN useradd --uid 10001 --create-home --home-dir /home/cad cad
COPY deploy/container/keyring-entrypoint.sh /usr/local/bin/keyring-entrypoint
USER cad
ENV GOPATH=/home/cad/go GOCACHE=/home/cad/.cache/go-build GOFLAGS=-mod=readonly GOTOOLCHAIN=local
WORKDIR /src
COPY --chown=cad:cad go.mod go.sum ./
COPY --chown=cad:cad research/copilot-adapter/go.mod research/copilot-adapter/go.sum ./research/copilot-adapter/
RUN go mod download && go mod verify
COPY --chown=cad:cad . .
EXPOSE 7317
ENTRYPOINT ["/usr/local/bin/keyring-entrypoint"]
CMD ["sh", "scripts/keyring-check.sh"]
