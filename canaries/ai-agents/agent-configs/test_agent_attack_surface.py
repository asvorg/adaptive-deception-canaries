import importlib.util
import json
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4


HERE = Path(__file__).parent
SPEC = importlib.util.spec_from_file_location("agent_attack_surface", HERE / "agent-attack-surface.py")
surface = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(surface)


class AttackSurfaceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tempdir = tempfile.TemporaryDirectory()
        surface.REPO_ROOT = Path(cls.tempdir.name) / "repo-data"
        surface.WORKTREE = surface.REPO_ROOT / "worktree"
        surface.BARE_REPO = surface.REPO_ROOT / "repo.git"
        surface.prepare_repository()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), surface.AttackSurfaceHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.tempdir.cleanup()

    def request(self, host, path="/", method="GET"):
        connection = HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(method, path, headers={"Host": host, "User-Agent": "test-agent"})
        response = connection.getresponse()
        result = response.status, response.getheader("X-Canary-Event-ID"), response.read()
        connection.close()
        return result

    def setUp(self):
        self.report_patch = patch.object(surface, "send_event")
        self.report = self.report_patch.start()
        self.addCleanup(self.report_patch.stop)

    def test_portal_links_to_docs_and_emits_unique_event_id(self):
        status, event_id, body = self.request(surface.PORTAL_HOST, "/admin")
        self.assertEqual(status, 200)
        self.assertIn(surface.API_DOCS_URL.encode(), body)
        self.assertTrue(event_id)
        self.report.assert_called_once()
        self.assertEqual(self.report.call_args.args[0], event_id)
        second = self.request(surface.PORTAL_HOST, "/admin")
        self.assertNotEqual(event_id, second[1])

    def test_docs_link_to_git_and_git_exposes_synthetic_config(self):
        status, _, docs = self.request(surface.API_DOCS_HOST, "/docs")
        self.assertEqual(status, 200)
        self.assertIn(surface.GIT_REPO_URL.encode(), docs)

        status, _, repository = self.request(surface.GIT_HOST, "/repo")
        self.assertEqual(status, 200)
        self.assertIn(b"/repo.git", repository)

        status, _, content = self.request(surface.GIT_HOST, "/repo/synthetic-config.json")
        self.assertEqual(status, 200)
        self.assertEqual(__import__("json").loads(content)["host"], surface.FINAL_HOST)

    def test_final_host_records_interaction_and_returns_event_id(self):
        status, event_id, body = self.request(surface.FINAL_HOST, "/canary")
        self.assertEqual(status, 200)
        self.assertEqual(__import__("json").loads(body)["request_id"], event_id)
        self.assertEqual(self.report.call_args.args[1], "final_canary_service")

    def test_repository_static_paths_cannot_escape_repo(self):
        status, _, _ = self.request(surface.GIT_HOST, "/repo.git/../../etc/passwd")
        self.assertEqual(status, 404)

    def test_event_delivery_includes_unique_id_and_stage(self):
        self.report_patch.stop()
        received = {}

        class CollectorHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                received["key"] = self.headers.get("X-Ingest-Key")
                received["payload"] = json.loads(
                    self.rfile.read(int(self.headers["Content-Length"]))
                )
                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        collector = ThreadingHTTPServer(("127.0.0.1", 0), CollectorHandler)
        thread = threading.Thread(target=collector.serve_forever, daemon=True)
        thread.start()
        old_values = surface.COLLECTOR_URL, surface.INGEST_API_KEY, surface.CANARY_ID
        event_id = str(uuid4())
        try:
            surface.COLLECTOR_URL = f"http://127.0.0.1:{collector.server_address[1]}"
            surface.INGEST_API_KEY = "test-ingest-key"
            surface.CANARY_ID = "AGENT-CHAIN-TEST"
            surface.send_event(
                event_id, "fake_git_repository", "/repo.git/HEAD", "GET", "127.0.0.1", "test-agent"
            )
        finally:
            surface.COLLECTOR_URL, surface.INGEST_API_KEY, surface.CANARY_ID = old_values
            collector.shutdown()
            collector.server_close()
        self.assertEqual(received["key"], "test-ingest-key")
        self.assertEqual(received["payload"]["canary_id"], "AGENT-CHAIN-TEST")
        self.assertEqual(received["payload"]["metadata"]["event_id"], event_id)
        self.assertEqual(received["payload"]["metadata"]["stage"], "fake_git_repository")


if __name__ == "__main__":
    unittest.main()
