# Benchmarks

Measured with `cmd/cadbench` (`make bench`). It starts `ctrlaltdek serve` on a free loopback port and measures:

- **Startup:** time until `/healthz` answers.
- **Idle cost:** CPU and RSS from `/proc` over a 20 s idle window, with the fixture collectors running.
- **Snapshot:** size and latency of `/v1/read/snapshot`, 40 samples.
- **SSE deltas:** event count, rate and sizes over 10 s.
- **View patches:** request latency, and the latency from a patch to the matching SSE `view` event at a subscribed client.

Each run writes `results.json` and `results.md` to `bench-out/`, which is git-ignored.

## 2026-12-18 — Raspberry Pi 4 (M1 fixture slice)

Host: Raspberry Pi 4 Model B Rev 1.4, 4 × Cortex-A72, 8 GB, Debian 12 (kernel 6.12, aarch64), Go 1.27.5. **The host was not idle:** load average was about 6.5, including an unrelated process using about 108 % of one core. Treat latencies as upper bounds.

| Metric | Value |
|---|---|
| Sources (total, including 50 synthetic) | 58 |
| Startup to healthy | 60 ms |
| Idle CPU (% of one core, 20 s window) | 1.2 % |
| RSS after idle / peak | 18.8 / 18.8 MiB |
| Snapshot size | 70.4 KiB |
| Snapshot latency p50 / p95 | 3.7 / 5.8 ms |
| Delta events | 130 (13.0/s) |
| Delta size p50 / p95 / max | 722 / 729 / 1596 B |
| View patch request p50 / p95 | 2.6 / 4.6 ms |
| Patch → SSE view event p50 / p95 | 2.7 / 4.7 ms |
| View event size p50 | 901 B |

Conditions: fixture mode, memory store, `--fixture-speed 1s`, loopback HTTP, one client. Latency includes Go HTTP client overhead.

Footprint of the same build:

- **Binary:** 12.7 MB static (`CGO_ENABLED=0 -trimpath -s -w`).
- **Embedded web client:** 416 KiB uncompressed in total, of which 145 KiB is fonts. That is `index.html` 8.8 KiB, `app.js` 56 KiB (16 KiB gzip -9), `render.js` 8.9 KiB, `app.css` 23.9 KiB. There is no build step, framework or third-party request.

### Reading the results

- Refreshes are incremental. The measured p95 delta was under 1 KiB, not the maximum. The client reloads a snapshot on resync. Ordinary fixture refreshes do not invoke an agent (`collect.TestFixtureRefreshesNeverNeedAgent`).
- The 13 deltas per second come from the deliberately fast fixture collectors (1 s unit, 58 sources). Real sources poll far less often (HTTP sources: at least 60 s).
- Idle cost is dominated by those fixture collectors. In a live deployment idle CPU is expected to be lower, but that has not been measured yet.

### Not yet measured

- The disk store, which needs an OS credential store; this host has no Secret Service outside the test containers.
- Many concurrent browser clients.
- Long-running memory growth over hours or days.
- Model and agent inference cost, which needs a real adapter.
- Browser-side rendering cost on low-end devices.
