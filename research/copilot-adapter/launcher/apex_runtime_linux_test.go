//go:build linux && amd64

package launcher

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ctrlaltdek/ctrlaltdek/internal/adapterprotocol"
	"golang.org/x/sys/unix"
)

const apexCLIHash = "d1eadd609a339dfd7131a677b375885dee1eeedf27fffe93c06a40d1db0a5bb3"

const apexPackageDir = "opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/"

var apexPackageHashes = map[string]string{
	".extraction-complete":                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	"app.js":                              "f9c7ccd05ed044ae5da76aef9347cec40bf7ed77c054a49c4c8baff321b5995d",
	"cli-main.js":                         "1bfee646df407d65eefaa953eada625e2d0cbf20bf7341763f1578baee2d3ff0",
	"index.js":                            "f11e2451a0678348b9d7830325c0ffe239554caf351f12e6d1e6a13c6b93b9ef",
	"restart-supervisor.js":               "8b24c520e61f5235f11a5df616ff11ff78d4d85f768ae9b324c2d33157e57cfc",
	"prebuilds/linux-x64/cli-native.node": "927d9bfa11b44d2deb49d6ca6caf063610015a0f940cae4c2e9cba9e490e858e",
	"prebuilds/linux-x64/runtime.node":    "5ed825be285326462830f01a1442b865f299e8662289e81044217f92f61b2aeb",
}

var apexNativeMapping = regexp.MustCompile(`mmap\([^\n]*PROT_EXEC[^\n]*</opt/ctrlaltdek/cache/pkg/linux-x64/1\.0\.129/prebuilds/linux-x64/cli-native\.node>[^\n]*\) += 0x[0-9a-f]+`)

var (
	apexTraceLine  = regexp.MustCompile(`^\[pid ([0-9]+)\] (.*)$`)
	apexTraceClone = regexp.MustCompile(`(?:clone(?:3)?\(|<\.\.\. clone(?:3)? resumed>).* = ([0-9]+)$`)
)

type apexSocketAttempt struct {
	pid, family, result string
}

func inspectApexTrace(trace string) (bool, bool) {
	children := make(map[string][]string)
	pending := make(map[string]string)
	var sockets []apexSocketAttempt
	var runtimePID string
	execOK := false
	for _, line := range strings.Split(trace, "\n") {
		match := apexTraceLine.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		pid, call := match[1], match[2]
		if strings.HasPrefix(call, `execveat(1024</opt/ctrlaltdek/copilot>, ""`) {
			runtimePID = pid
			execOK = strings.HasSuffix(call, ") = 0")
		} else if pid == runtimePID && strings.HasPrefix(call, "<... execveat resumed>") &&
			strings.HasSuffix(call, "= 0") {
			execOK = true
		}
		if child := apexTraceClone.FindStringSubmatch(call); child != nil {
			children[pid] = append(children[pid], child[1])
		}
		for _, family := range []string{"AF_INET", "AF_INET6"} {
			if strings.HasPrefix(call, "socket("+family+",") {
				if strings.HasSuffix(call, "<unfinished ...>") {
					pending[pid] = family
				} else {
					sockets = append(sockets, apexSocketAttempt{pid, family, call})
				}
			}
		}
		if strings.HasPrefix(call, "<... socket resumed>") {
			if family, ok := pending[pid]; ok {
				sockets = append(sockets, apexSocketAttempt{pid, family, call})
				delete(pending, pid)
			}
		}
	}
	if runtimePID == "" || !execOK || len(pending) != 0 {
		return false, false
	}
	descendants := map[string]bool{runtimePID: true}
	queue := []string{runtimePID}
	for len(queue) > 0 {
		pid := queue[0]
		queue = queue[1:]
		for _, child := range children[pid] {
			if !descendants[child] {
				descendants[child] = true
				queue = append(queue, child)
			}
		}
	}
	probeDenied := map[string]bool{}
	runtimeDenied := false
	for _, socket := range sockets {
		denied := strings.Contains(socket.result, "= -1 EPERM") ||
			strings.Contains(socket.result, "= -1 EACCES") ||
			strings.Contains(socket.result, "= -1 EAFNOSUPPORT")
		if descendants[socket.pid] {
			if !denied {
				return false, false
			}
			runtimeDenied = true
		} else if denied {
			probeDenied[socket.family] = true
		}
	}
	return probeDenied["AF_INET"] && probeDenied["AF_INET6"], runtimeDenied
}

func validateApexPackage(manifest []RootFile) error {
	found := make(map[string]bool)
	for _, entry := range manifest {
		if !strings.HasPrefix(entry.Path, "opt/ctrlaltdek/cache/") {
			continue
		}
		name := strings.TrimPrefix(entry.Path, apexPackageDir)
		hash, ok := apexPackageHashes[name]
		if !strings.HasPrefix(entry.Path, apexPackageDir) || !ok || found[name] ||
			entry.Executable || entry.SHA256 != hash {
			return fmt.Errorf("unapproved Apex package file %q", entry.Path)
		}
		found[name] = true
	}
	if len(found) != len(apexPackageHashes) {
		return fmt.Errorf("Apex package is incomplete")
	}
	return nil
}

func TestValidateApexPackage(t *testing.T) {
	var valid []RootFile
	for name, hash := range apexPackageHashes {
		valid = append(valid, RootFile{Path: apexPackageDir + name, SHA256: hash})
	}
	if err := validateApexPackage(valid); err != nil {
		t.Fatal(err)
	}
	missing := append([]RootFile(nil), valid[1:]...)
	modified := append([]RootFile(nil), valid...)
	modified[0].SHA256 = strings.Repeat("0", 64)
	executable := append([]RootFile(nil), valid...)
	executable[0].Executable = true
	extra := append(append([]RootFile(nil), valid...), RootFile{Path: apexPackageDir + "extra"})
	duplicate := append(append([]RootFile(nil), valid...), valid[0])
	for name, entries := range map[string][]RootFile{
		"missing": missing, "modified": modified, "executable": executable, "extra": extra, "duplicate": duplicate,
	} {
		t.Run(name, func(t *testing.T) {
			if err := validateApexPackage(entries); err == nil {
				t.Fatal("invalid package accepted")
			}
		})
	}
}

func TestApexNativeMapping(t *testing.T) {
	const successful = `mmap(0x1000, 4096, PROT_READ|PROT_EXEC, MAP_PRIVATE, 18</opt/ctrlaltdek/cache/pkg/linux-x64/1.0.129/prebuilds/linux-x64/cli-native.node>, 0) = 0x2000`
	if !apexNativeMapping.MatchString(successful) {
		t.Fatal("verified addon mapping rejected")
	}
	for _, invalid := range []string{
		strings.Replace(successful, " = 0x2000", " = -1 EPERM", 1),
		strings.Replace(successful, "/opt/ctrlaltdek/cache/", "/run/", 1),
		strings.Replace(successful, "PROT_READ|PROT_EXEC", "PROT_READ", 1),
	} {
		if apexNativeMapping.MatchString(invalid) {
			t.Fatal("unverified addon mapping accepted")
		}
	}
}

func TestInspectApexTrace(t *testing.T) {
	const trace = `[pid 10] socket(AF_INET, SOCK_STREAM, 0) = -1 EAFNOSUPPORT
[pid 10] socket(AF_INET6, SOCK_STREAM, 0 <unfinished ...>
[pid 10] <... socket resumed>) = -1 EAFNOSUPPORT
[pid 20] execveat(1024</opt/ctrlaltdek/copilot>, "", [], 0, AT_EMPTY_PATH <unfinished ...>
[pid 20] <... execveat resumed>) = 0
[pid 20] clone(flags=CLONE_THREAD <unfinished ...>
[pid 20] <... clone resumed>) = 21
[pid 21] clone(flags=CLONE_THREAD) = 22
[pid 22] socket(AF_INET, SOCK_DGRAM, 0) = -1 EPERM
`
	if probe, runtime := inspectApexTrace(trace); !probe || !runtime {
		t.Fatal("safe runtime trace rejected")
	}
	for _, invalid := range []string{
		strings.Replace(trace, "socket(AF_INET, SOCK_DGRAM, 0) = -1 EPERM", "socket(AF_INET, SOCK_DGRAM, 0) = 5", 1),
		strings.Replace(trace, "[pid 20] <... execveat resumed>) = 0", "[pid 20] <... execveat resumed>) = -1 EPERM", 1),
	} {
		if probe, runtime := inspectApexTrace(invalid); probe || runtime {
			t.Fatal("unsafe runtime trace accepted")
		}
	}
}

// TestApexOfflineSyntheticSession is explicitly operator-enabled and is never part of
// ordinary tests. Its root, manifest and trace path are prepared separately.
func TestApexOfflineSyntheticSession(t *testing.T) {
	if os.Getenv("CAD_APEX_LAB") != "1" {
		t.Skip("requires the separately approved Apex laboratory")
	}
	root, manifestPath := os.Getenv("CAD_APEX_LAB_ROOT"), os.Getenv("CAD_APEX_LAB_MANIFEST")
	tracePath := os.Getenv("CAD_APEX_LAB_TRACE")
	if os.Geteuid() == 0 || !filepath.IsAbs(tracePath) {
		t.Fatal("an unprivileged operator and absolute trace path are required")
	}
	if err := validateTrustedPath(root, true); err != nil {
		t.Fatalf("untrusted root: %v", err)
	}
	if err := validateTrustedPath(manifestPath, false); err != nil {
		t.Fatalf("untrusted manifest: %v", err)
	}
	manifestInfo, err := os.Lstat(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	digest, _, err := hashTrustedFile(manifestPath, manifestInfo)
	if err != nil || digest != os.Getenv("CAD_APEX_LAB_MANIFEST_SHA256") {
		t.Fatal("manifest digest mismatch")
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil || len(raw) > 64<<10 {
		t.Fatal("manifest unavailable or oversized")
	}
	var manifest []RootFile
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal("invalid manifest")
	}
	pinned := false
	for _, entry := range manifest {
		if entry.Path == "opt/ctrlaltdek/copilot" && entry.SHA256 == apexCLIHash && entry.Executable {
			pinned = true
		}
	}
	if !pinned {
		t.Fatal("the operator-approved CLI is not pinned")
	}
	if err := validateApexPackage(manifest); err != nil {
		t.Fatal(err)
	}
	if err := verifyRootFS(root, "opt/ctrlaltdek/probe", manifest); err != nil {
		t.Fatal(err)
	}
	for _, mountpoint := range []string{"dev", "proc", "run", "sys", "tmp"} {
		entries, err := os.ReadDir(filepath.Join(root, mountpoint))
		if err != nil || len(entries) != 0 {
			t.Fatalf("sandbox mountpoint %s must be empty", mountpoint)
		}
	}
	controllers, err := os.ReadFile("/sys/fs/cgroup/cgroup.controllers")
	if err != nil {
		t.Fatal(err)
	}
	available := parseControllerList(string(controllers))
	if !available["cpu"] || !available["memory"] || !available["pids"] {
		t.Fatal("required cgroup controllers unavailable")
	}
	if err := exec.Command("sudo", "-n", "true").Run(); err != nil {
		t.Fatal("sudo is not authenticated in this terminal")
	}
	trace, err := os.OpenFile(tracePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("cannot create private trace")
	}
	defer trace.Close()
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	unit := "ctrlaltdek-apex-lab-" + hex.EncodeToString(nonce[:])
	parent, child, err := adapterprotocol.NewPrivateSocketPair()
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	defer child.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sudo", "-n", "systemd-run", "--system", "--quiet",
		"--pipe", "--wait", "--collect", "--expand-environment=no", "--unit="+unit,
		"--property=Type=exec", "--property=RootDirectory="+root, "--property=DynamicUser=yes",
		"--property=PrivateNetwork=yes", "--property=PrivateDevices=yes", "--property=MountAPIVFS=yes",
		"--property=ProtectProc=invisible", "--property=ProcSubset=pid",
		"--property=ProtectSystem=strict", "--property=ProtectHome=yes", "--property=NoNewPrivileges=yes",
		"--property=CapabilityBoundingSet=", "--property=AmbientCapabilities=",
		"--property=RestrictAddressFamilies=AF_UNIX", "--property=RestrictNamespaces=yes",
		"--property=SystemCallArchitectures=native",
		"--property=SystemCallFilter=~io_uring_setup io_uring_enter io_uring_register pidfd_getfd",
		"--property=SystemCallErrorNumber=EPERM",
		"--property=TemporaryFileSystem=/run:rw,nosuid,nodev,noexec,size=512M,mode=1777",
		"--property=BindReadOnlyPaths=/run/systemd/inaccessible/dir:/sys /run/systemd/inaccessible/dir:/tmp /run/systemd/inaccessible/dir:/var/tmp",
		"--property=MemoryMax=2G", "--property=MemorySwapMax=0",
		"--property=CPUQuota=100%", "--property=CPUQuotaPeriodSec=100ms",
		"--property=TasksMax=128", "--property=LimitCORE=0", "--property=LimitNOFILE=4096",
		"--property=RuntimeMaxSec=100s", "--property=KillMode=control-group",
		"/usr/bin/strace", "-f", "-qq", "-yy", "-s", "64", "-e", "trace=%process,%file,%network,%memory",
		"/opt/ctrlaltdek/probe")
	cmd.Stdin, cmd.Stdout = child, child
	cmd.Stderr = &boundedTrace{out: trace, remaining: 16 << 20}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	finished := false
	defer func() {
		if !finished {
			if output, err := exec.Command("sudo", "-n", "systemctl", "stop", unit).CombinedOutput(); err != nil {
				t.Errorf("stop unit: %v: %s", err, output)
			}
			_ = cmd.Wait()
		}
	}()
	if err := child.Close(); err != nil {
		t.Fatal(err)
	}
	if err := parent.SetDeadline(time.Now().Add(105 * time.Second)); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(io.LimitReader(parent, 4096))
	line, err := reader.ReadString('\n')
	if err != nil || line != "ready-for-independent-inspection\n" {
		t.Fatal("probe did not reach the pre-execution inspection point")
	}
	group := inspectApexOfflineUnit(t, unit, root)
	if err := verifyRootFS(root, "opt/ctrlaltdek/probe", manifest); err != nil {
		t.Fatalf("runtime root changed during service setup: %v", err)
	}
	req := adapterprotocol.Request{
		Version: adapterprotocol.Version, RequestID: unit, ProfileID: "apex-synthetic",
		ProcessorID: "apex-synthetic", CredentialGeneration: "apex-synthetic",
		DeadlineUnixMS: time.Now().Add(90 * time.Second).UnixMilli(), ModelPolicy: adapterprotocol.ModelAuto,
		UnknownProcessorPolicy: adapterprotocol.AllowUnknownProcessor,
		PayloadJSON:            `{"prompt":"synthetic offline test"}`, MaxOutputBytes: 4096,
	}
	request, err := adapterprotocol.EncodeRequest(req, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var header [4]byte
	binary.BigEndian.PutUint32(header[:], uint32(len(request)))
	if _, err := parent.Write(append(append([]byte("s"), header[:]...), request...)); err != nil {
		t.Fatal(err)
	}
	var status bytes.Buffer
	for _, expected := range []string{"ip-sockets-denied\n", "runtime-started\n", "credential-channel-ready\n"} {
		line, readErr := reader.ReadString('\n')
		status.WriteString(line)
		if readErr != nil || line != expected {
			t.Fatalf("laboratory probe did not reach credential handoff: %q, %v", status.String(), readErr)
		}
	}
	broker, peer := net.Pipe()
	defer peer.Close()
	served := make(chan error, 1)
	var authorized bool
	go func() {
		served <- adapterprotocol.ServeSyntheticCredentials(ctx, broker, req, req.CredentialGeneration,
			func(_ context.Context, attempt adapterprotocol.CredentialAttempt) error {
				if attempt.Host != "github.com" || attempt.Reason != "initial" || attempt.Sequence != 1 {
					return fmt.Errorf("unexpected synthetic credential attempt")
				}
				authorized = true
				return nil
			})
	}()
	if err := relayApexFrame(reader, peer); err != nil {
		t.Fatal("synthetic broker request unavailable")
	}
	if err := relayApexFrame(peer, parent); err != nil {
		t.Fatal("synthetic broker response unavailable")
	}
	if err := peer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-served; err != nil || !authorized {
		t.Fatal("synthetic credential was not authorized")
	}
	rest, err := io.ReadAll(reader)
	output := append(status.Bytes(), rest...)
	waitErr := cmd.Wait()
	finished = true
	if err != nil || waitErr != nil {
		t.Fatalf("laboratory probe failed: %v; %v; status %q", err, waitErr, output)
	}
	if err := trace.Sync(); err != nil {
		t.Fatal(err)
	}
	traceBytes, err := os.ReadFile(tracePath)
	if err != nil {
		t.Fatal("cannot read runtime trace")
	}
	if !apexNativeMapping.Match(traceBytes) {
		t.Fatal("trace does not establish executable mapping of the verified native addon")
	}
	if bytes.Contains(traceBytes, []byte(adapterprotocol.SyntheticCredential)) {
		t.Fatal("synthetic credential appeared in trace")
	}
	if !bytes.Contains(output, []byte("ip-sockets-denied\nruntime-started\n")) ||
		!bytes.Contains(output, []byte("\nruntime-stopped\n")) {
		t.Fatalf("synthetic session did not finish safely: %q", output)
	}
	probeDenied, runtimeDenied := inspectApexTrace(string(traceBytes))
	if !probeDenied {
		t.Fatal("trace does not establish guarded execution and IPv4/IPv6 socket denial")
	}
	if bytes.Contains(output, []byte("session-create-blocked-offline\n")) {
		if !runtimeDenied && !bytes.Contains(output, []byte("proxy-resolution-denied\n")) {
			t.Fatal("neither runtime network denial nor proxy resolution denial was observed")
		}
	} else if !bytes.Contains(output, []byte("session-created\nsynthetic-result ")) {
		t.Fatalf("synthetic session outcome unavailable: %q", output)
	}
	events, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", group, "cgroup.events"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err == nil && !strings.Contains(string(events), "populated 0\n") {
		t.Fatal("laboratory cgroup remains populated")
	}
	t.Logf("runtime observed; status %q; trace %s", strings.TrimSpace(string(output)), tracePath)
}

func relayApexFrame(r io.Reader, w io.Writer) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return err
	}
	size := binary.BigEndian.Uint32(header[:])
	if size == 0 || size > 16<<10 {
		return fmt.Errorf("synthetic credential frame rejected")
	}
	if n, err := w.Write(header[:]); err != nil {
		return err
	} else if n != len(header) {
		return io.ErrShortWrite
	}
	_, err := io.CopyN(w, r, int64(size))
	return err
}

func TestRelayApexFrame(t *testing.T) {
	for _, raw := range [][]byte{nil, {0, 0, 0, 0}, {0, 0, 64, 1}, {0, 0, 0, 2, 'a'}} {
		if err := relayApexFrame(bytes.NewReader(raw), io.Discard); err == nil {
			t.Fatal("invalid frame accepted")
		}
	}
	raw := []byte{0, 0, 0, 2, 'o', 'k'}
	var out bytes.Buffer
	if err := relayApexFrame(bytes.NewReader(raw), &out); err != nil || !bytes.Equal(raw, out.Bytes()) {
		t.Fatalf("valid frame rejected: %v", err)
	}
}

type boundedTrace struct {
	out       io.Writer
	remaining int
}

func (b *boundedTrace) Write(p []byte) (int, error) {
	if len(p) > b.remaining {
		return 0, fmt.Errorf("trace exceeded its limit")
	}
	n, err := b.out.Write(p)
	b.remaining -= n
	return n, err
}

func inspectApexOfflineUnit(t *testing.T, unit, root string) string {
	t.Helper()
	out, err := exec.Command("systemctl", "show", unit, "--property=MainPID", "--value").Output()
	pid, parseErr := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || parseErr != nil || pid <= 1 {
		t.Fatal("cannot identify sandbox process")
	}
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal("cannot pin sandbox process identity")
	}
	defer unix.Close(pidfd)
	proc := fmt.Sprintf("/proc/%d", pid)
	status, err := os.ReadFile(filepath.Join(proc, "status"))
	if err != nil || !strings.Contains(string(status), "CapEff:\t0000000000000000\n") ||
		!strings.Contains(string(status), "CapPrm:\t0000000000000000\n") ||
		!strings.Contains(string(status), "CapInh:\t0000000000000000\n") ||
		!strings.Contains(string(status), "CapAmb:\t0000000000000000\n") ||
		!strings.Contains(string(status), "NoNewPrivs:\t1\n") ||
		!strings.Contains(string(status), "Seccomp:\t2\n") {
		t.Fatal("sandbox privilege restrictions are not enforced")
	}
	foundUID := false
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 5 && fields[0] == "Uid:" {
			uid, err := strconv.Atoi(fields[2])
			if err != nil || uid <= 0 {
				t.Fatal("sandbox is not running as an unprivileged user")
			}
			foundUID = true
		}
	}
	if !foundUID {
		t.Fatal("sandbox UID unavailable")
	}
	rootInfo, err := os.Stat(root)
	if err != nil {
		t.Fatal("cannot inspect verified root")
	}
	rootStat, ok := rootInfo.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("cannot identify verified root")
	}
	identity, err := exec.Command("sudo", "-n", "stat", "-Lc", "%d:%i", "--", filepath.Join(proc, "root")).Output()
	if err != nil || strings.TrimSpace(string(identity)) != fmt.Sprintf("%d:%d", rootStat.Dev, rootStat.Ino) {
		t.Fatal("sandbox root identity differs from verified root")
	}
	for _, name := range []string{"ns/net", "ns/mnt"} {
		value, err := exec.Command("sudo", "-n", "readlink", "--", filepath.Join(proc, name)).Output()
		if err != nil {
			t.Fatalf("cannot inspect %s", name)
		}
		got := strings.TrimSpace(string(value))
		host, err := os.Readlink(filepath.Join("/proc/self", name))
		if err != nil || got == host {
			t.Fatalf("sandbox %s is not isolated", name)
		}
	}
	mounts, err := exec.Command("sudo", "-n", "cat", "--", filepath.Join(proc, "mountinfo")).Output()
	if err != nil {
		t.Fatal("cannot inspect sandbox mounts")
	}
	if !safeApexMounts(string(mounts)) {
		t.Fatalf("sandbox mounts are not isolated and bounded: %s", describeApexMounts(string(mounts)))
	}
	inaccessible, err := os.Stat("/run/systemd/inaccessible/dir")
	if err != nil {
		t.Fatal("cannot inspect systemd inaccessible directory")
	}
	inaccessibleStat, ok := inaccessible.Sys().(*syscall.Stat_t)
	if !ok || inaccessibleStat.Uid != 0 || inaccessible.Mode().Perm() != 0 {
		t.Fatal("systemd inaccessible directory is unsafe")
	}
	want := fmt.Sprintf("%d:%d", inaccessibleStat.Dev, inaccessibleStat.Ino)
	for _, path := range []string{"sys", "tmp", "var/tmp"} {
		value, err := exec.Command("sudo", "-n", "stat", "-Lc", "%d:%i", "--", filepath.Join(proc, "root", path)).Output()
		if err != nil || strings.TrimSpace(string(value)) != want {
			t.Fatalf("sandbox %s is not inaccessible (got %q, want %q, error %v): %s", path, strings.TrimSpace(string(value)), want, err, describeApexMounts(string(mounts)))
		}
	}
	cgroup, err := os.ReadFile(filepath.Join(proc, "cgroup"))
	if err != nil || !strings.HasPrefix(string(cgroup), "0::/") {
		t.Fatal("sandbox cgroup unavailable")
	}
	group := strings.TrimSpace(strings.TrimPrefix(string(cgroup), "0::"))
	if !strings.HasPrefix(group, "/") || !strings.Contains(group, unit) || filepath.Clean(group) != group {
		t.Fatal("sandbox cgroup identity mismatch")
	}
	for name, want := range map[string]string{
		"memory.max": "2147483648", "memory.swap.max": "0", "pids.max": "128", "cpu.max": "100000 100000",
	} {
		value, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", group, name))
		if err != nil || strings.TrimSpace(string(value)) != want {
			t.Fatalf("sandbox %s is not enforced", name)
		}
	}
	fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
	if n, err := unix.Poll(fds, 0); err != nil || n != 0 {
		t.Fatal("sandbox process changed during inspection")
	}
	return group
}

func describeApexMounts(mounts string) string {
	var selected []string
	for _, line := range strings.Split(mounts, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && (fields[4] == "/" || fields[4] == "/sys" || fields[4] == "/run" || fields[4] == "/tmp" || fields[4] == "/proc" || fields[4] == "/var/tmp") {
			selected = append(selected, line)
		}
	}
	return strings.Join(selected, "; ")
}

func safeApexMounts(mounts string) bool {
	type requirement struct{ fs, access string }
	required := map[string]requirement{
		"/":     {"", "ro"},
		"/run":  {"tmpfs", "rw"},
		"/proc": {"proc", "rw"},
	}
	found := map[string]bool{}
	for _, line := range strings.Split(mounts, "\n") {
		parts := strings.SplitN(line, " - ", 2)
		if len(parts) != 2 {
			continue
		}
		fields, fs := strings.Fields(parts[0]), strings.Fields(parts[1])
		if len(fields) < 6 || len(fs) < 3 {
			continue
		}
		req, ok := required[fields[4]]
		if !ok {
			continue
		}
		opts := "," + fields[5] + ","
		valid := (req.fs == "" || fs[0] == req.fs) && strings.Contains(opts, ","+req.access+",")
		if fields[4] != "/" {
			valid = valid && strings.Contains(opts, ",nosuid,") && strings.Contains(opts, ",nodev,") &&
				strings.Contains(opts, ",noexec,")
		}
		if fields[4] == "/proc" {
			super := "," + fs[2] + ","
			valid = valid && strings.Contains(super, ",hidepid=invisible,") && strings.Contains(super, ",subset=pid,")
		}
		if fields[4] == "/run" {
			valid = valid && strings.Contains(","+fs[2]+",", ",size=524288k,")
		}
		found[fields[4]] = valid
	}
	for mount := range required {
		if !found[mount] {
			return false
		}
	}
	return true
}

func TestSafeApexMounts(t *testing.T) {
	const root = "1 0 8:1 / / ro,relatime - ext4 /dev/test rw\n"
	const run = "3 1 0:3 / /run rw,nosuid,nodev,noexec - tmpfs tmpfs rw,size=524288k\n"
	const proc = "4 1 0:4 / /proc rw,nosuid,nodev,noexec - proc proc rw,hidepid=invisible,subset=pid\n"
	valid := root + run + proc
	if !safeApexMounts(valid) {
		t.Fatal("safe mount configuration rejected")
	}
	for name, mounts := range map[string]string{
		"missing":       root + run,
		"writable root": strings.Replace(valid, "/ / ro,", "/ / rw,", 1),
		"host run":      strings.Replace(valid, "- tmpfs tmpfs rw", "- ext4 /dev/root rw", 1),
		"unbounded run": strings.Replace(valid, ",size=524288k", "", 1),
		"executable":    strings.Replace(valid, "/run rw,nosuid,nodev,noexec", "/run rw,nosuid,nodev", 1),
		"visible proc":  strings.Replace(valid, ",hidepid=invisible", "", 1),
		"full proc":     strings.Replace(valid, ",subset=pid", "", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if safeApexMounts(mounts) {
				t.Fatal("unsafe mount configuration accepted")
			}
		})
	}
}
