#!/usr/bin/env python3
"""Root-only, local synthetic contract test for the Apex kernel tracer."""

import mmap
import os
from pathlib import Path
import signal
import selectors
import shutil
import subprocess
import sys
import tempfile
import time


def fixture():
    with tempfile.TemporaryDirectory(prefix="cad-trace-fixture-") as temporary:
        native = Path(temporary) / "prebuilds/linux-x64/runtime.node"
        native.parent.mkdir(parents=True)
        native.write_bytes(b"\0" * mmap.PAGESIZE)
        with native.open("rb") as source:
            with mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
                assert mapped[0] == 0
        subprocess.run(["/usr/bin/true"], env={}, check=True)
        try:
            os.execve("/cad-synthetic-missing-executable", ["synthetic-missing"], {})
        except FileNotFoundError:
            pass


def main():
    marker = "synthetic-value-must-not-be-printed"
    if sys.argv[1:] == ["--bootstrap"]:
        os.execve(
            sys.executable,
            [sys.executable, str(Path(__file__).resolve()), "--fixture"],
            {"CAD_TRACE_MARKER": marker},
        )
    if sys.argv[1:] == ["--fixture"]:
        fixture()
        return
    if sys.argv[1:]:
        raise SystemExit("usage: test-apex-runtime-trace.py [--fixture]")
    if os.geteuid() != 0:
        raise SystemExit("This synthetic tracing test requires root.")
    bpftrace = shutil.which("bpftrace")
    if not bpftrace:
        raise SystemExit("bpftrace is required; no alternative tracer is used.")
    here = Path(__file__).resolve()
    tracer = here.with_name("apex-runtime-trace.bt")
    with tempfile.TemporaryDirectory(prefix="cad-trace-python-") as temporary:
        executable = Path(temporary) / "python3"
        executable.symlink_to(sys.executable)
        observer = subprocess.Popen(
            [bpftrace, "-q", "-B", "none", str(tracer), str(executable)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            with selectors.DefaultSelector() as ready:
                ready.register(observer.stdout, selectors.EVENT_READ)
                if not ready.select(timeout=15):
                    raise SystemExit("The standalone observer timed out before readiness.")
            first = observer.stdout.readline()
            if first.strip() != "TRACE_READY":
                raise SystemExit("The standalone observer did not become ready.")
            subprocess.run(
                [str(executable), str(here), "--bootstrap"],
                env={},
                check=True,
                timeout=30,
            )
            time.sleep(0.2)
            observer.send_signal(signal.SIGINT)
            output, errors = observer.communicate(timeout=15)
        finally:
            if observer.poll() is None:
                observer.kill()
                observer.communicate()
    if observer.returncode != 0 or errors.strip():
        raise SystemExit(f"Tracing failed: status={observer.returncode}\n{errors}")
    events = first + output
    for required in (
        "TRACE_READY",
        "exec-success ",
        "fork ",
        "file-map ",
        "exec-failed ",
        "exit ",
        "TRACE_STOPPED",
    ):
        if required not in events:
            raise SystemExit(f"Missing synthetic event: {required}\n{events}")
    if marker in events or "CAD_TRACE_MARKER" in events:
        raise SystemExit("The tracer exposed an environment name or value.")
    print("PASS: exec, fork, file mmap, failed exec and exit; no environment values exposed.")


if __name__ == "__main__":
    main()
