import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import app
import bootstrap


class BootstrapTest(unittest.TestCase):
    def setUp(self):
        self.ip = "192.0.2.1"
        self.srv = {"ip": self.ip, "id": 4, "name": "node", "status_available": True}
        self.data = dict(action="deploy", server_id=4, ip=self.ip, url="https://panel.test",
                         key="scoped", password="vt test", pt={
                             "qb": {"host": self.ip, "port": 8090},
                             "vertex": {"api_url": "http://192.0.2.1:90"}})
        self.fetch = Mock(return_value=[self.srv])
        self.vertex = Mock()
        self.vertex.return_value.list_active_downloader_for_ip.return_value = {"client_id": "ab"}

    def apply(self, old):
        with patch.object(bootstrap, "qb_online", return_value=True):
            return bootstrap.provision(old, self.data, self.fetch, self.vertex, app.verify_password)

    def test_rotation(self):
        cfg, info = self.apply({"hr_config": {"categories": ["hr"]}, "rss_ids": ["a"]})
        self.assertTrue(info["monitor_only"] and info["password_ok"] and info["client"])
        self.assertEqual(cfg["servers"][0]["client_id"], "ab")
        self.assertEqual(cfg["servers"][0]["master_server_id"], "4")
        self.data.update(action="inject", password="other", key="rotated")
        new, info = self.apply(cfg)
        self.assertFalse(info["password_ok"])
        self.assertEqual(new, dict(cfg, master_api_key="rotated"))

    def test_failure_never_commits(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            old = {"admin_password": "old", "master_api_key": "oldkey"}
            bootstrap.atomic_save(path, old)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.fetch.return_value *= 2
            with redirect_stdout(io.StringIO()) as output:
                self.assertEqual(bootstrap.main(path, io.StringIO(json.dumps(self.data)),
                                                self.fetch, self.vertex, app.verify_password), 2)
            self.assertEqual(json.loads(output.getvalue()), {"error": "scope"})
            with open(path) as f:
                self.assertEqual(json.load(f), old)

    def test_install_and_validation(self):
        self.data.update(action="install")
        cfg, result = self.apply({})
        self.assertFalse(result["bound"])
        self.fetch.assert_not_called()
        self.assertTrue(app.verify_password(cfg["admin_password_hash"], "vt test"))
        self.data.update(action="inject", url="http://insecure")
        with self.assertRaisesRegex(bootstrap.Invalid, "https"):
            self.apply(cfg)
        with self.assertRaisesRegex(bootstrap.Invalid, "multi"):
            self.apply({"servers": [{}, {}]})

    def test_no_mutations_while_observing(self):
        cfg, _ = self.apply({"rss_ids": ["1"]})
        with patch.object(app, "load_config", return_value=cfg), patch.object(
                app, "fetch_master_instances", return_value=[dict(self.srv, throttled=True)]), patch.object(
                app, "EnhancedVertexClient") as vertex, patch.object(app, "log_to_db", return_value=(False, "")) as log, patch.object(
                app, "send_notifications"), patch.object(app.requests, "Session") as session:
            client = session.return_value.__enter__.return_value
            client.post.return_value.status_code = 200
            client.get.return_value.status_code = 503
            app.run_monitor_task()
            log.assert_called_once()
            vertex.return_value.list_rss_rules.assert_not_called()
            self.assertEqual(client.post.call_count, 1)
            self.assertEqual(client.get.call_count, 1)

    def test_http(self):
        c = app.app.test_client()
        self.assertEqual(c.get("/healthz").json["protocol"], 1)
        with c.session_transaction() as s:
            s["logged_in"] = True
        cfg = dict(master_api_key="private", master_api_url="https://example.org", monitor_only=True)
        with patch.object(app, "load_config", side_effect=lambda: dict(cfg)), patch.object(app, "save_config_file") as save:
            self.assertNotIn("private", c.get("/api/config").text)
            self.assertEqual(c.post("/api/config", json={"monitor_only": False}).status_code, 400)
            c.post("/api/config", json={"monitor_only": True})
            self.assertEqual(save.call_args.args[0]["master_api_key"], "private")
