from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from bson.int64 import Int64

from alert_mail import Delivery, Relay, send
from alert_state import finish_delivery, initialize, next_delivery, record, validate_settings
from probes import Checks, Result, alert, crawler


SETTINGS = {"enabled": True, "revision": Int64(1), "to": ["maintainer@example.test"],
            "cc": ["ops@example.test"], "bcc": ["private@example.test"]}
FAILED = {"node:web": (False, alert("Webserver unavailable", "Primary web <private>",
                                    "HTTP 503", "Website is up", "Check the portal container"))}
HEALTHY = {"node:web": (True, {})}
OK = Result(True, True)
TIMEOUT = Result(False, False, "Connection timed out")


class StorageTest(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.path = Path(work.name) / "state.sqlite"
        initialize(self.path)

    def test_threshold_cache_retry_and_recovery(self):
        record(self.path, FAILED, SETTINGS, 100)
        record(self.path, FAILED, None, 115)
        self.assertIsNone(next_delivery(self.path, 115))
        initialize(self.path)
        record(self.path, FAILED, None, 130)
        settings, incident, recipients = next_delivery(self.path, 130)
        self.assertEqual(settings, SETTINGS)
        self.assertEqual(recipients, SETTINGS["to"] + SETTINGS["cc"] + SETTINGS["bcc"])
        finish_delivery(self.path, settings, incident,
                        Delivery(set(SETTINGS["to"]), set(SETTINGS["bcc"]), "SMTP refused recipients"), 130)
        self.assertIsNone(next_delivery(self.path, 144))
        record(self.path, FAILED, None, 145)
        settings, attempt, recipients = next_delivery(self.path, 145)
        self.assertEqual(incident["id"], attempt["id"])
        self.assertEqual(recipients, SETTINGS["cc"])
        finish_delivery(self.path, settings, attempt, Delivery(set(recipients), set()), 146)
        record(self.path, FAILED, None, 160)
        self.assertIsNone(next_delivery(self.path, 160))
        for now, result in [(175, HEALTHY), (190, HEALTHY), (205, FAILED), (220, FAILED), (235, FAILED)]:
            record(self.path, result, None, now)
        self.assertNotEqual(next_delivery(self.path, 235)[1]["id"], incident["id"])

    def test_disable_and_resolution_hold_unsent_email(self):
        for now in [100, 115, 130]:
            record(self.path, FAILED, {**SETTINGS, "enabled": False}, now)
        self.assertIsNone(next_delivery(self.path, 130))
        record(self.path, FAILED, SETTINGS, 145)
        self.assertIsNotNone(next_delivery(self.path, 145))
        record(self.path, HEALTHY, None, 160)
        record(self.path, HEALTHY, None, 175)
        self.assertIsNone(next_delivery(self.path, 175))


class MailTest(unittest.TestCase):
    def test_headers_tls_and_safe_alternative_mime(self):
        relay = Relay("smtp.example.test", 25, "starttls", "alerts@example.test")
        incident = {"id": "example", "since": 180, "alert": FAILED["node:web"][1]}
        recipients = SETTINGS["to"] + SETTINGS["cc"] + SETTINGS["bcc"]
        with patch("alert_mail.smtplib.SMTP") as mock:
            mock.return_value.send_message.return_value = {recipients[1]: (451, b"try again")}
            delivery = send(relay, SETTINGS, incident, recipients)
        smtp = mock.return_value
        self.assertEqual([call[0] for call in smtp.method_calls], ["starttls", "send_message", "close"])
        self.assertTrue(smtp.starttls.call_args.kwargs["context"].check_hostname)
        self.assertEqual(delivery.accepted, {recipients[0], recipients[2]})
        self.assertEqual(smtp.send_message.call_args.kwargs["to_addrs"], recipients)
        message = smtp.send_message.call_args.args[0]
        self.assertIsNone(message["Bcc"])
        self.assertNotIn(recipients[2], message.as_string())
        self.assertIn("HTTP 503", message.get_body(("plain",)).get_content())
        html = message.get_body(("html",)).get_content()
        self.assertIn("Primary web &lt;private&gt;", html)
        self.assertIn("ACTION REQUIRED", html)

    def test_recipient_validation(self):
        self.assertEqual(validate_settings(SETTINGS), SETTINGS)
        for replacement in ({"to": []}, {"bcc": SETTINGS["to"]}, {"cc": ["x@a.test\r\nCc: x@b.test"]}):
            with self.assertRaises(ValueError):
                validate_settings({**SETTINGS, **replacement})


class ProbeTest(unittest.TestCase):
    def test_crawler_idle_timer_and_failed_exit(self):
        timer = {"ActiveState": "active"}
        service = {"LoadState": "loaded", "ActiveState": "inactive", "Result": "success"}
        units = {"zimbra-pilot-crawler.timer": timer, "zimbra-pilot-crawler.service": service}
        self.assertTrue(crawler(units).ok)
        service.update(Result="exit-code", ExecMainStatus="137")
        self.assertIn("137", crawler(units).error)
        timer["ActiveState"] = "inactive"
        self.assertIn("timer", crawler(units).error)

    def test_each_survivor_reports_peer_outage_without_component_duplicates(self):
        nodes = {role: {"address": role, "backend_host": f"{role}.example.test"}
                 for role in ("primary", "standby", "third")}
        for survivor, failed in [("standby", "primary"), ("primary", "standby")]:
            with self.subTest(survivor=survivor), patch("probes.ssl.create_default_context"), \
                    patch("probes.https", side_effect=lambda host, *args: OK if host == "vip" else TIMEOUT), \
                    patch("probes.peer_status", return_value=(TIMEOUT, None)), patch("probes.tcp", return_value=OK):
                mongo = type("Mongo", (), {"member": lambda self, role: TIMEOUT if role == failed else OK,
                                            "majority": lambda self: OK})()
                checks = Checks({"node": survivor, "nodes": nodes, "vip": "vip", "entry_ca": "", "backend_ca": "",
                                 "ssh_known_hosts": ""}, mongo, "")
                result = checks.run()
                checks.pool.shutdown()
                self.assertEqual([key for key, (health, _) in result.items() if health is False], [f"{failed}:host"])
                self.assertIn("writable with 2 of 3", result[f"{failed}:host"][1]["impact"])


if __name__ == "__main__":
    unittest.main()
