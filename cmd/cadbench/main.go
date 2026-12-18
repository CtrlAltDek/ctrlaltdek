// Command cadbench is a repeatable benchmark for the fixture vertical slice:
// startup time, idle CPU and memory, snapshot and incremental delta sizes, and
// operator-visible responsiveness (patch request → SSE view event).
//
//	go build -o bin/ctrlaltdek ./cmd/ctrlaltdek
//	go run ./cmd/cadbench --bin bin/ctrlaltdek --sources 50 --out bench-out
//
// CPU and RSS sampling reads /proc and is therefore Linux-only; other platforms
// report those fields as unavailable rather than estimating them.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type result struct {
	When          time.Time          `json:"when"`
	Host          map[string]string  `json:"host"`
	Sources       int                `json:"extraSyntheticSources"`
	TotalSources  int                `json:"totalSources"`
	StartupMS     float64            `json:"startupToHealthyMs"`
	IdleSeconds   float64            `json:"idleWindowSeconds"`
	IdleCPUPct    *float64           `json:"idleCpuPercentOfOneCore,omitempty"`
	RSSMiB        *float64           `json:"rssMiB,omitempty"`
	RSSPeakMiB    *float64           `json:"rssPeakMiB,omitempty"`
	SnapshotBytes int                `json:"snapshotBytes"`
	SnapshotMS    map[string]float64 `json:"snapshotLatencyMs"`
	Deltas        int                `json:"deltaEvents"`
	DeltaBytes    map[string]float64 `json:"deltaBytes"`
	DeltaRate     float64            `json:"deltaEventsPerSecond"`
	PatchMS       map[string]float64 `json:"patchRequestMs"`
	PatchEventMS  map[string]float64 `json:"patchToEventMs"`
	PatchEventB   map[string]float64 `json:"patchEventBytes"`
	Notes         []string           `json:"notes"`
}

func main() {
	bin := flag.String("bin", "bin/ctrlaltdek", "path to the ctrlaltdek binary")
	sources := flag.Int("sources", 50, "additional synthetic fixture sources")
	idle := flag.Duration("idle", 20*time.Second, "idle sampling window")
	samples := flag.Int("samples", 40, "requests per latency measurement")
	out := flag.String("out", "bench-out", "output directory for results.json and results.md")
	flag.Parse()
	if err := run(*bin, *sources, *idle, *samples, *out); err != nil {
		fmt.Fprintln(os.Stderr, "cadbench:", err)
		os.Exit(1)
	}
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

func run(bin string, sources int, idle time.Duration, samples int, outDir string) error {
	port, err := freePort()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "cadbench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	tokFile := filepath.Join(tmp, "token")
	base := fmt.Sprintf("http://127.0.0.1:%d", port)

	res := &result{When: time.Now().UTC(), Sources: sources, Host: hostInfo()}
	start := time.Now()
	cmd := exec.Command(bin, "serve", "--listen", fmt.Sprintf("127.0.0.1:%d", port), "--pairing-token-file", tokFile,
		"--fixture-sources", strconv.Itoa(sources), "--log-level", "error")
	cmd.Stdout, cmd.Stderr = io.Discard, os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() }()

	client := &http.Client{Timeout: 10 * time.Second}
	deadline := time.Now().Add(15 * time.Second)
	for {
		r, err := client.Get(base + "/healthz")
		if err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				break
			}
		}
		if time.Now().After(deadline) {
			return errors.New("server did not become healthy within 15s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	res.StartupMS = ms(time.Since(start))

	var tok []byte
	for i := 0; i < 100 && len(bytes.TrimSpace(tok)) == 0; i++ {
		tok, _ = os.ReadFile(tokFile)
		time.Sleep(20 * time.Millisecond)
	}
	jar, _ := cookiejar.New(nil)
	client.Jar = jar
	csrf, err := pair(client, base, strings.TrimSpace(string(tok)))
	if err != nil {
		return err
	}

	// Idle: server running with collectors ticking, no clients attached.
	pid := cmd.Process.Pid
	cpu0, ok0 := procCPU(pid)
	t0 := time.Now()
	var peak float64
	for time.Since(t0) < idle {
		time.Sleep(500 * time.Millisecond)
		if r, ok := procRSS(pid); ok && r > peak {
			peak = r
		}
	}
	cpu1, ok1 := procCPU(pid)
	res.IdleSeconds = time.Since(t0).Seconds()
	if ok0 && ok1 {
		pct := (cpu1 - cpu0) / res.IdleSeconds * 100
		res.IdleCPUPct = &pct
	}
	if r, ok := procRSS(pid); ok {
		res.RSSMiB = &r
		res.RSSPeakMiB = &peak
	} else {
		res.Notes = append(res.Notes, "CPU/RSS sampling requires Linux /proc; not measured on "+runtime.GOOS)
	}

	// Snapshot size and latency.
	var snapLat []float64
	for i := 0; i < samples; i++ {
		t := time.Now()
		b, err := get(client, base+"/v1/read/snapshot?workspace=personal")
		if err != nil {
			return err
		}
		snapLat = append(snapLat, ms(time.Since(t)))
		res.SnapshotBytes = len(b)
		if i == 0 {
			var s struct {
				Sources []json.RawMessage `json:"sources"`
				Cursor  int64             `json:"cursor"`
			}
			_ = json.Unmarshal(b, &s)
			res.TotalSources = len(s.Sources)
		}
	}
	res.SnapshotMS = stats(snapLat)

	// SSE: delta sizes and patch round trips.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events := make(chan sse, 4096)
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/v1/read/events", nil)
	stream := &http.Client{Jar: jar}
	resp, err := stream.Do(req)
	if err != nil {
		return err
	}
	go readSSE(resp.Body, events)

	var deltaSizes []float64
	collect := time.After(10 * time.Second)
	t1 := time.Now()
loop:
	for {
		select {
		case ev := <-events:
			if ev.typ == "delta" {
				deltaSizes = append(deltaSizes, float64(len(ev.data)))
			}
		case <-collect:
			break loop
		}
	}
	res.Deltas = len(deltaSizes)
	res.DeltaBytes = stats(deltaSizes)
	res.DeltaRate = float64(len(deltaSizes)) / time.Since(t1).Seconds()

	var patchLat, eventLat, eventBytes []float64
	rev, err := currentRevision(client, base)
	if err != nil {
		return err
	}
	for i := 0; i < samples; i++ {
		title := fmt.Sprintf("Release watch %d", i%2)
		body := fmt.Sprintf(`{"workspaceId":"personal","viewId":"release-watch","baseRevision":%d,"summary":"bench","ops":[{"op":"setTitle","title":%q}]}`, rev, title)
		t := time.Now()
		b, status, err := post(client, base+"/v1/view/patch", csrf, base, body)
		if err != nil || status != 200 {
			return fmt.Errorf("patch failed: %d %s %v", status, b, err)
		}
		patchLat = append(patchLat, ms(time.Since(t)))
		var v struct {
			Revision int64 `json:"revision"`
		}
		_ = json.Unmarshal(b, &v)
		rev = v.Revision
		timeout := time.After(5 * time.Second)
	wait:
		for {
			select {
			case ev := <-events:
				if ev.typ == "view" && strings.Contains(ev.data, fmt.Sprintf(`"revision":%d`, rev)) {
					eventLat = append(eventLat, ms(time.Since(t)))
					eventBytes = append(eventBytes, float64(len(ev.data)))
					break wait
				}
			case <-timeout:
				return fmt.Errorf("no view event for revision %d", rev)
			}
		}
	}
	res.PatchMS = stats(patchLat)
	res.PatchEventMS = stats(eventLat)
	res.PatchEventB = stats(eventBytes)
	res.Notes = append(res.Notes, "Fixture mode, memory store; loopback HTTP; one client. Latency includes Go HTTP client overhead.")

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	j, _ := json.MarshalIndent(res, "", "  ")
	if err := os.WriteFile(filepath.Join(outDir, "results.json"), j, 0o644); err != nil {
		return err
	}
	md := markdown(res)
	if err := os.WriteFile(filepath.Join(outDir, "results.md"), []byte(md), 0o644); err != nil {
		return err
	}
	fmt.Print(md)
	return nil
}

type sse struct{ typ, data string }

func readSSE(r io.ReadCloser, out chan<- sse) {
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 8<<20)
	var typ string
	var data strings.Builder
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if typ != "" || data.Len() > 0 {
				select {
				case out <- sse{typ, data.String()}:
				default:
				}
			}
			typ = ""
			data.Reset()
		case strings.HasPrefix(line, "event: "):
			typ = strings.TrimPrefix(line, "event: ")
		case strings.HasPrefix(line, "data: "):
			data.WriteString(strings.TrimPrefix(line, "data: "))
		}
	}
}

func pair(c *http.Client, base, token string) (string, error) {
	b, status, err := post(c, base+"/v1/session/pair", "", base, fmt.Sprintf(`{"token":%q}`, token))
	if err != nil || status != 200 {
		return "", fmt.Errorf("pairing failed: %d %s %v", status, b, err)
	}
	var r struct {
		CSRF string `json:"csrf"`
	}
	return r.CSRF, json.Unmarshal(b, &r)
}

func currentRevision(c *http.Client, base string) (int64, error) {
	b, err := get(c, base+"/v1/read/snapshot?workspace=personal")
	if err != nil {
		return 0, err
	}
	var s struct {
		Views []struct {
			ID       string `json:"id"`
			Revision int64  `json:"revision"`
		} `json:"views"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return 0, err
	}
	for _, v := range s.Views {
		if v.ID == "release-watch" {
			return v.Revision, nil
		}
	}
	return 0, errors.New("release-watch view not found")
}

func get(c *http.Client, url string) ([]byte, error) {
	r, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s: %d", url, r.StatusCode)
	}
	return io.ReadAll(r.Body)
}

func post(c *http.Client, url, csrf, origin, body string) ([]byte, int, error) {
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", origin)
	if csrf != "" {
		req.Header.Set("X-CAD-CSRF", csrf)
	}
	r, err := c.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer r.Body.Close()
	b, err := io.ReadAll(r.Body)
	return b, r.StatusCode, err
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

func stats(v []float64) map[string]float64 {
	if len(v) == 0 {
		return map[string]float64{"n": 0}
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	pct := func(p float64) float64 { return s[int(p*float64(len(s)-1)+0.5)] }
	var sum float64
	for _, x := range s {
		sum += x
	}
	return map[string]float64{"n": float64(len(s)), "p50": pct(0.5), "p95": pct(0.95), "max": s[len(s)-1], "mean": sum / float64(len(s))}
}

// procCPU returns user+system CPU seconds for pid (Linux only).
func procCPU(pid int) (float64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0, false
	}
	f := strings.Fields(s[i+2:])
	if len(f) < 13 {
		return 0, false
	}
	ut, _ := strconv.ParseFloat(f[11], 64)
	st, _ := strconv.ParseFloat(f[12], 64)
	return (ut + st) / 100, true // USER_HZ is 100 on supported Linux targets
}

func procRSS(pid int) (float64, bool) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			f := strings.Fields(line)
			kb, _ := strconv.ParseFloat(f[1], 64)
			return kb / 1024, true
		}
	}
	return 0, false
}

func hostInfo() map[string]string {
	h := map[string]string{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": strconv.Itoa(runtime.NumCPU()), "go": runtime.Version()}
	if b, err := os.ReadFile("/proc/device-tree/model"); err == nil {
		h["model"] = strings.TrimRight(string(b), "\x00\n")
	} else if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(l, "model name") {
				h["model"] = strings.TrimSpace(strings.SplitN(l, ":", 2)[1])
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		h["memTotal"] = strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(b), "\n", 2)[0], "MemTotal:"))
	}
	return h
}

func f1(p *float64) string {
	if p == nil {
		return "not measured"
	}
	return fmt.Sprintf("%.1f", *p)
}

func markdown(r *result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "### CtrlAltDek fixture benchmark — %s\n\n", r.When.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&b, "Host: %s · %s/%s · %s CPUs · %s · %s\n\n", r.Host["model"], r.Host["goos"], r.Host["goarch"], r.Host["cpus"], r.Host["memTotal"], r.Host["go"])
	fmt.Fprintf(&b, "| Metric | Value |\n|---|---|\n")
	fmt.Fprintf(&b, "| Sources (total, incl. %d synthetic) | %d |\n", r.Sources, r.TotalSources)
	fmt.Fprintf(&b, "| Startup to healthy | %.0f ms |\n", r.StartupMS)
	fmt.Fprintf(&b, "| Idle CPU (%% of one core, %.0f s window) | %s |\n", r.IdleSeconds, f1(r.IdleCPUPct))
	fmt.Fprintf(&b, "| RSS after idle / peak | %s / %s MiB |\n", f1(r.RSSMiB), f1(r.RSSPeakMiB))
	fmt.Fprintf(&b, "| Snapshot size | %.1f KiB |\n", float64(r.SnapshotBytes)/1024)
	fmt.Fprintf(&b, "| Snapshot latency p50 / p95 | %.1f / %.1f ms |\n", r.SnapshotMS["p50"], r.SnapshotMS["p95"])
	fmt.Fprintf(&b, "| Delta events | %d (%.1f/s) |\n", r.Deltas, r.DeltaRate)
	fmt.Fprintf(&b, "| Delta size p50 / p95 / max | %.0f / %.0f / %.0f B |\n", r.DeltaBytes["p50"], r.DeltaBytes["p95"], r.DeltaBytes["max"])
	fmt.Fprintf(&b, "| View patch request p50 / p95 | %.1f / %.1f ms |\n", r.PatchMS["p50"], r.PatchMS["p95"])
	fmt.Fprintf(&b, "| Patch → SSE view event p50 / p95 | %.1f / %.1f ms |\n", r.PatchEventMS["p50"], r.PatchEventMS["p95"])
	fmt.Fprintf(&b, "| View event size p50 | %.0f B |\n", r.PatchEventB["p50"])
	for _, n := range r.Notes {
		fmt.Fprintf(&b, "\n_%s_\n", n)
	}
	return b.String()
}
