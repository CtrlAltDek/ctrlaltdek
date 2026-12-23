#!/usr/bin/env python3
"""Daemon-free contract tests for the experimental live-container wrapper."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


WRAPPER = Path(__file__).resolve().with_name("container-live.sh")


class ContainerLiveTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cad-container-live-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.log = self.directory / "docker-calls.jsonl"
        self.cert = self.directory / "server.crt"
        self.key = self.directory / "server.key"
        self.cert.write_text("synthetic certificate\n")
        self.key.write_text("synthetic key\n")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("CAD_")}
        self.env.update({
            "PATH": str(self.directory) + os.pathsep + os.environ["PATH"],
            "DOCKER": str(self.directory / "docker"),
            "FAKE_DOCKER_LOG": str(self.log),
            "CAD_LIVE_NETWORK": "synthetic-network",
            "CAD_LIVE_TLS_CERT": str(self.cert),
            "CAD_LIVE_TLS_KEY": str(self.key),
        })
        self.executable("docker", """
import json, os, sys
with open(os.environ["FAKE_DOCKER_LOG"], "a") as log:
    log.write(json.dumps(sys.argv[1:]) + "\\n")
if sys.argv[1:3] == ["network", "inspect"] and os.environ.get("FAKE_NETWORK_DENY"):
    sys.exit(1)
""")
        self.executable("ip", """
print("2: test inet 192.168.50.103/24 scope global test")
""")
        self.executable("stat", """
import os, sys
print("10001:444" if sys.argv[-1].endswith(".crt") else os.environ.get("FAKE_KEY_META", "10001:400"))
""")

    def executable(self, name, body):
        path = self.directory / name
        path.write_text("#!" + sys.executable + "\n" + body)
        path.chmod(0o700)

    def run_wrapper(self, **environment):
        self.log.unlink(missing_ok=True)
        result = subprocess.run(
            ["bash", str(WRAPPER), "serve"],
            env=self.env | environment,
            capture_output=True, text=True, timeout=10,
        )
        calls = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return result, calls

    def test_loopback_and_assigned_lan_use_existing_tls_and_exact_host(self):
        for bind in ["127.0.0.1", "192.168.50.103"]:
            with self.subTest(bind=bind):
                result, calls = self.run_wrapper(CAD_LIVE_BIND=bind)
                self.assertEqual(result.returncode, 0, result.stderr)
                run = calls[-1]
                self.assertEqual(run[0], "run")
                self.assertEqual(run[run.index("--publish") + 1], bind + ":7317:7317")
                self.assertEqual(run[run.index("--allow-host") + 1], bind + ":7317")
                self.assertEqual(run[run.index("--tls-cert") + 1], "/home/cad/tls-cert.pem")
                self.assertEqual(run[run.index("--tls-key") + 1], "/home/cad/tls-key.pem")
                self.assertIn(f"type=bind,source={self.key},target=/home/cad/tls-key.pem,readonly", run)
                self.assertIn("--read-only", run)
                self.assertIn("no-new-privileges:true", run)
                self.assertNotIn("--require-tls", run)
                self.assertNotIn("--detach", run)

    def test_unsafe_or_unassigned_binds_never_call_docker(self):
        for bind in ["0.0.0.0", "::", "8.8.8.8", "192.168.50.104", "localhost", "10.1.2.999"]:
            with self.subTest(bind=bind):
                result, calls = self.run_wrapper(CAD_LIVE_BIND=bind)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("CAD_LIVE_BIND", result.stderr)
                self.assertEqual(calls, [])

    def test_missing_tls_never_calls_docker_even_on_loopback(self):
        for cert, key in [("", ""), (str(self.cert), ""), ("", str(self.key))]:
            with self.subTest(cert=cert, key=key):
                result, calls = self.run_wrapper(CAD_LIVE_TLS_CERT=cert, CAD_LIVE_TLS_KEY=key)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("require HTTPS", result.stderr)
                self.assertEqual(calls, [])

    def test_invalid_key_paths_or_permissions_never_call_docker(self):
        for change in [
            {"CAD_LIVE_TLS_KEY": "relative.key"},
            {"CAD_LIVE_TLS_KEY": str(self.directory / "missing.key")},
            {"CAD_LIVE_TLS_KEY": str(self.directory / "key,target=other")},
            {"FAKE_KEY_META": "10001:444"},
            {"FAKE_KEY_META": "0:400"},
        ]:
            with self.subTest(change=change):
                result, calls = self.run_wrapper(**change)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("TLS", result.stderr)
                self.assertEqual(calls, [])

    def test_unavailable_network_never_starts_or_creates_a_container(self):
        result, calls = self.run_wrapper(FAKE_NETWORK_DENY="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual([call[:2] for call in calls], [
            ["volume", "inspect"], ["network", "inspect"],
        ])


if __name__ == "__main__":
    unittest.main()
