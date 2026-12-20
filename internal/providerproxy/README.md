# Managed provider tunnel

This package is an unwired transport component, not a live provider route or
an isolation boundary. It accepts a private adapter capability, validates
requested destinations against an exact broker-owned allowlist and uses one
explicitly configured HTTPS CONNECT proxy. Each tunnel has bounded duration,
bytes and concurrency; there is no ambient proxy lookup or direct fallback.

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
control socket, configure and verify the external proxy, and record decisions
and outcomes without logging secrets or payloads.

An optional broker-owned callback can provide a preemptive Basic
`Proxy-Authorization` value for the HTTPS proxy. The caller must obtain it
from an approved credential store, honor cancellation and transfer ownership
of its buffer; the broker clears that buffer after sending or rejecting it.
This does not establish production credential custody, and the callback is not
wired into the application. Plain HTTP proxies and challenge-based schemes
such as NTLM and Negotiate are unsupported. DNS policy verification, actual
Copilot endpoint compatibility and real-runtime bypass tests remain open.
