import tempfile
import unittest
from unittest.mock import patch

import app


class InspectionTest(unittest.TestCase):
    def setUp(self):
        tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.object(app, "DB_FILE", tmp + "/monitor.db"))
        app.init_db()
        self.c = app.app.test_client()
        self.cfg = {"servers": [{"name": "test", "ip": "192.0.2.1", "master_server_id": 4}],
                    "rss_ids": ["a"], "monitor_only": False}
        self.enterContext(patch.object(app, "load_config", return_value=self.cfg))
        self.master = self.enterContext(patch.object(app, "fetch_master_instances"))
        self.master.return_value = [{"id": 4, "throttled": False, "status_available": True}]
        session = self.enterContext(patch.object(app.requests, "Session"))
        self.client = session.return_value.__enter__.return_value
        self.client.post.return_value.status_code = 200
        self.client.get.return_value.status_code = 200
        self.client.get.return_value.json.return_value = {"server_state": {"alltime_ul": 0, "alltime_dl": 0}}
        self.vertex = self.enterContext(patch.object(app, "EnhancedVertexClient")).return_value
        self.notify = self.enterContext(patch.object(app, "send_notifications"))

    def stats(self):
        return self.c.get("/api/stats_advanced").get_json()

    def test_real_completion_and_failure(self):
        data = self.stats()
        self.assertIsNone(data["last_updated"])
        self.assertTrue(data["servers"][0]["pending"])
        self.assertEqual((data["summary"]["offline"], data["summary"]["unknown"]), (0, 1))
        app.run_monitor_task(initial=True)
        ok = self.stats()
        self.assertEqual(ok["summary"]["high"], 1)
        self.assertTrue(ok["last_updated"])
        app.init_db()
        with patch.object(app.time, "time", return_value=ok["inspection_id"] + 600):
            self.assertEqual(self.stats()["last_updated"], ok["last_updated"])
            self.master.side_effect = RuntimeError("test")
            app.run_monitor_task()
            failed = self.stats()
        self.assertGreater(failed["inspection_id"], ok["inspection_id"])
        self.assertFalse(failed["servers"][0]["pending"])
        self.assertEqual(failed["servers"][0]["status"], "unknown")
        self.assertEqual(failed["summary"]["offline"], 0)

    def test_first_run_is_read_only_and_expired_data_is_unknown(self):
        self.master.return_value[0]["throttled"] = True
        app.run_monitor_task(initial=True)
        self.assertEqual(self.stats()["summary"]["low"], 1)
        self.assertEqual(self.client.post.call_count, 1)
        self.assertEqual(self.client.get.call_count, 1)
        self.vertex.list_rss_rules.assert_not_called()
        self.notify.assert_not_called()
        self.master.return_value[0]["status_available"] = False
        app.run_monitor_task(initial=True)
        self.assertEqual(self.stats()["summary"]["unknown"], 1)

    def test_unconfigured_and_first_binding(self):
        with patch.object(app, "load_config", return_value={}):
            app.run_monitor_task(initial=True)
        self.assertIsNone(self.stats()["last_updated"])
        with self.c.session_transaction() as s:
            s["logged_in"] = True
        with patch.object(app, "load_config", return_value={}), patch.object(
                app, "save_config_file"), patch.object(app.scheduler, "add_job") as add:
            self.c.post("/api/config", json=dict(self.cfg, monitor_only=True))
            self.assertEqual(add.call_args.kwargs["kwargs"], {"initial": True})
