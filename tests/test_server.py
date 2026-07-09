import json
import os
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import server


class ServerTests(unittest.TestCase):
    def setUp(self):
        server.alerts.clear()
        server.history.clear()
        server.snapshots.clear()
        server.latest_snapshot = {}
        server.last_received = 0.0
        server._ai_cache.clear()
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_state_file = server.STATE_FILE
        server.STATE_FILE = os.path.join(self._tmpdir.name, "state.json")

    def tearDown(self):
        server.STATE_FILE = self._orig_state_file
        self._tmpdir.cleanup()

    def test_duplicate_alerts_are_suppressed(self):
        snapshot = {
            "timestamp": "12:00:00",
            "listening_ports": [9001],
            "cpu_percent": 90,
            "mem_percent": 95,
        }

        server.detect_alerts(snapshot)
        server.detect_alerts(snapshot)

        self.assertEqual(len(server.alerts), 3)
        self.assertEqual(
            [alert["msg"] for alert in server.alerts.list()],
            [
                "Memory critical: 95% used",
                "CPU at 90% — system under heavy load",
                "Suspicious port 9001 open — Tor relay",
            ],
        )

    def test_listening_ports_list_avoids_substring_false_positives(self):
        # "23" appears inside the IP text but no port 23 is actually listening
        snapshot = {
            "timestamp": "12:00:00",
            "listening_ports": [8080, 443],
            "ports": "ESTABLISHED 192.168.1.23:55001 -> 10.0.0.5:443",
            "cpu_percent": 10,
            "mem_percent": 50,
        }

        server.detect_alerts(snapshot)

        self.assertEqual(len(server.alerts), 0)

    def test_legacy_text_snapshot_still_detects_ports(self):
        snapshot = {
            "timestamp": "12:00:00",
            "ports": "TCP 0.0.0.0:4444 LISTENING",
            "cpu_percent": 10,
            "mem_percent": 50,
        }

        server.detect_alerts(snapshot)

        self.assertEqual(
            [a["msg"] for a in server.alerts.list()],
            ["Suspicious port 4444 open — Metasploit default"],
        )

    def test_state_survives_restart(self):
        server.history.append({"time": "12:00:00", "cpu": 40, "mem": 60})
        server.alerts.append({"time": "12:00:00", "severity": "HIGH", "msg": "test alert"})
        server.save_state()

        server.history.clear()
        server.alerts.clear()
        server.load_state()

        self.assertEqual(list(server.history), [{"time": "12:00:00", "cpu": 40, "mem": 60}])
        self.assertEqual(server.alerts.list(), [{"time": "12:00:00", "severity": "HIGH", "msg": "test alert"}])

    def test_non_local_requests_are_rejected(self):
        client = server.app.test_client()
        response = client.get("/metrics", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
        self.assertEqual(response.status_code, 403)

    def test_local_requests_are_allowed(self):
        client = server.app.test_client()
        response = client.get("/metrics", environ_overrides={"REMOTE_ADDR": "127.0.0.1"})
        self.assertEqual(response.status_code, 200)

    def test_snapshot_rejects_non_object_payload(self):
        client = server.app.test_client()
        response = client.post(
            "/snapshot",
            data="not json",
            content_type="application/json",
            environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
        )
        self.assertEqual(response.status_code, 400)

    def test_explain_serves_cached_analysis(self):
        server.latest_snapshot = {"cpu_percent": 5, "mem_percent": 40}
        server._ai_cache["security"] = (time.time(), "cached analysis")

        client = server.app.test_client()
        response = client.get("/explain/security", environ_overrides={"REMOTE_ADDR": "127.0.0.1"})

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(payload["explanation"], "cached analysis")
        self.assertTrue(payload["cached"])

    def test_export_returns_download(self):
        client = server.app.test_client()
        client.post(
            "/snapshot",
            json={"timestamp": "12:00:00", "cpu_percent": 5, "mem_percent": 40, "listening_ports": []},
            environ_overrides={"REMOTE_ADDR": "127.0.0.1"},
        )
        response = client.get("/export", environ_overrides={"REMOTE_ADDR": "127.0.0.1"})

        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment", response.headers.get("Content-Disposition", ""))
        payload = json.loads(response.data)
        self.assertEqual(len(payload["snapshots"]), 1)
        self.assertEqual(len(payload["history"]), 1)


if __name__ == "__main__":
    unittest.main()
