module github.com/ctrlaltdek/ctrlaltdek/research/copilot-adapter

go 1.27.3

toolchain go1.27.5

require (
	github.com/ctrlaltdek/ctrlaltdek v0.0.0
	github.com/microsoft/copilot-sdk/go/v2 v2.0.16
)

replace github.com/ctrlaltdek/ctrlaltdek => ../..

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/coder/websocket v1.8.16 // indirect
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/go-json-experiment/json v1.27.2 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/google/jsonschema-go v0.4.4 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
