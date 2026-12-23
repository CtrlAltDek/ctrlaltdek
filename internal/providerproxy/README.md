# Managed provider tunnel

This package is an unwired transport component, not a live provider route or
an isolation boundary. It accepts a private adapter capability, validates
requested destinations against an exact broker-owned allowlist and uses either
an explicitly selected direct route or an explicitly configured HTTPS CONNECT
proxy. Each tunnel has bounded duration, bytes and concurrency; there is no
fallback between routes.

The direct route is intended for personal deployments without a required proxy.
It accepts named hosts on port 443 only, resolves them in the broker, and checks
every actual dial address against the public-address policy. It refuses to run
when proxy environment variables are set. The adapter still needs an
independently verified private network namespace and can reach the provider
only through this broker-controlled relay. The forwarded stream is opaque:
the route does not itself verify TLS or prove the final virtual host.

The configured proxy's address and TLS trust roots are explicit. The proxy
must independently enforce public-only destination resolution; the
`ProxyEnforcesPublicDestinations` flag is an operator assertion, not a check
performed by this package. The proxy must be trusted not to redirect or
misroute a CONNECT request. TLS inside the tunnel is not intercepted, and
CONNECT destination matching does not prove HTTP operations, payloads, the
final virtual host on shared infrastructure or provider-side forwarding.
Those are explicit trust assumptions, not broker-enforced guarantees.

The Linux control channel passes one close-on-exec Unix socket capability per
authorized tunnel. The adapter-side loopback relay is in the research module;
it must only run inside an independently verified private network namespace.
Neither piece establishes that confinement. The caller must protect the
control socket, configure and verify the selected route, and record decisions
and outcomes without logging secrets or payloads.

## Endpoint planning

GitHub's [Copilot allowlist reference](https://docs.github.com/en/copilot/reference/copilot-allowlist-reference)
describes GitHub.com authentication, Copilot APIs and telemetry, including
`github.com`, `api.github.com`, `copilot-proxy.githubusercontent.com`,
`collector.github.com`, and `copilot-telemetry.githubusercontent.com`. It
also lists wildcard, subscription-specific and service-specific domains.
This list is not proof of the pinned runtime's exact requirements and does not
authorize any destination here. In particular, wildcard recommendations cannot
be supplied to this package's exact-host allowlist.

The operator must separately approve and configure the exact hosts and ports
needed for the selected authentication, discovery and inference flows, and
any telemetry that the deployment permits. Unknown destinations fail closed;
the broker cannot distinguish those flows when they share an encrypted
destination. Their complete runtime inventory remains unverified. An
enterprise policy requiring operation-level blocking or inspection must not
enable this destination-only path unless it supplies that enforcement
independently.

An optional broker-owned callback can provide a preemptive Basic
`Proxy-Authorization` value for the HTTPS proxy. The caller must obtain it
from an approved credential store, honor cancellation and transfer ownership
of its buffer; the broker clears that buffer after sending or rejecting it.
This does not establish production credential custody, and the callback is not
wired into the application. Plain HTTP proxies and challenge-based schemes
such as NTLM and Negotiate are unsupported. DNS policy verification, actual
Copilot endpoint compatibility and real-runtime bypass tests remain open.
