"""Offline policy simulations. No server, Docker, or cloud credentials are used."""
import importlib.machinery
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


loader = importlib.machinery.SourceFileLoader("pilot_ha", str(Path(__file__).with_name("pilot-ha")))
spec = importlib.util.spec_from_loader(loader.name, loader)
ha = importlib.util.module_from_spec(spec)
loader.exec_module(ha)


class SimulatedHost:
    def __init__(self):
        self.primary = {"protocol": 1, "db_reachable": True, "writable": True, "web": False,
                        "docker": True, "connector": True, "renewable": True,
                        "health_busy": False,
                        "replication": "Both copies current", "maintenance": False}
        self.primary_https = False
        self.local = {"recoverable": True, "writable": False, "replication": "Local secondary"}
        self.approvals = {"primary": True, "standby": False}
        self.fence_available = True
        self.calls = []

    def peer_health(self):
        return self.primary

    def local_health(self):
        return self.local

    def https_ready(self, node):
        return self.approvals[node] and (node == "standby" or self.primary_https)

    def replication_fence(self, action):
        self.calls.append("replication:" + action)
        if not self.fence_available:
            raise ha.Unavailable("Simulated firewall outage.")

    def peer(self, operation, **kwargs):
        self.calls.append(operation)
        return {"ha-fence": "fenced", "restart-web": "restarted", "ha-start": "ready",
                "ha-return": "ready", "ha-rejoin-ready": "fenced-rejoin-ready"}.get(operation, "")

    def storage(self, operation, **kwargs):
        self.calls.append(operation)
        if operation == "recover":
            self.local["writable"] = True
        return "ready" if operation == "handover-ready" else ""

    def ready(self):
        self.calls.append("ready")

    def standby_role(self, role):
        self.calls.append("role:" + role)

    def advertise(self):
        self.calls.append("advertise")

    def approval(self, node, approved=None):
        if approved is not None:
            self.calls.append((node, approved))
            self.approvals[node] = approved
        return self.approvals[node]


class FailoverTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.peer = SimulatedHost()
        self.controller = ha.Controller(Path(self.temp.name), {}, self.peer)
        self.current = 100 * ha.NANOSECONDS
        self.boot = "standby-boot"
        self.addCleanup(patch.stopall)
        patch.object(ha, "boottime", side_effect=lambda: self.current).start()
        patch.object(ha, "boot_id", side_effect=lambda: self.boot).start()
        self.controller.save(self.controller.state())

    def run_checks(self, count):
        for _ in range(count):
            self.controller.tick()

    def arm(self):
        self.controller.update({"revision": 0, "mode": "automatic", "failure_threshold": 3})

    def test_alert_only_stops_before_any_action(self):
        self.run_checks(5)
        self.assertEqual(self.peer.calls, [])
        self.assertIn("HTTPS failed", self.controller.status()["alerts"][-1]["message"])

    def test_replication_status_uses_the_standby_mongo_probe(self):
        del self.peer.primary["replication"]
        self.peer.primary_https = True
        self.peer.local["replication"] = "standby-current"
        self.run_checks(1)
        self.assertEqual(self.controller.status()["replication"], "standby-current")

        self.peer.local = {}
        self.run_checks(1)
        self.assertEqual(self.controller.status()["replication"], "Standby MongoDB unavailable")

    def test_failed_restart_fences_before_copied_data_and_route(self):
        self.arm()
        self.run_checks(3)
        self.assertEqual(self.peer.calls, ["restart-web"])
        self.run_checks(1)
        self.assertEqual(self.controller.status()["active_host"], "standby")
        calls = self.peer.calls
        self.assertLess(calls.index("ha-fence"), calls.index("recover"))
        self.assertLess(calls.index("ready"), calls.index(("primary", False)))
        self.assertLess(calls.index(("primary", False)), calls.index(("standby", True)))
        self.assertLess(calls.index(("standby", True)), calls.index("crawler-start"))
        with self.assertRaises(ha.Unavailable):
            self.controller.start_primary()

    def test_successful_restart_keeps_primary(self):
        self.arm()
        self.run_checks(3)
        self.peer.primary_https = True
        self.run_checks(4)
        self.assertEqual(self.peer.calls, ["restart-web"])
        self.assertEqual(self.controller.status()["active_host"], "primary")

    def test_missing_mongo_copy_blocks_fencing(self):
        self.arm()
        self.peer.local["recoverable"] = False
        self.run_checks(4)
        self.assertNotIn("ha-fence", self.peer.calls)
        self.assertIn("consistent local MongoDB", self.controller.status()["alerts"][-1]["message"])

    def test_missing_lease_record_blocks_unreachable_primary_takeover(self):
        self.arm()
        self.peer.primary = None
        self.run_checks(4)
        self.assertNotIn("recover", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "primary")
        self.assertIn("No verified primary lease", self.controller.status()["alerts"][-1]["message"])

    def test_unreachable_primary_requires_lease_expiry_and_replication_fence(self):
        self.arm()
        self.assertTrue(self.controller.grant_primary_lease())
        self.peer.primary = None
        self.run_checks(3)
        self.assertFalse(self.controller.grant_primary_lease())
        self.assertEqual(self.controller.status()["isolation"], "Waiting for primary lease to expire")
        self.assertNotIn("recover", self.peer.calls)
        self.current += ha.ISOLATION_SECONDS * ha.NANOSECONDS
        self.peer.fence_available = False
        self.run_checks(1)
        self.assertNotIn("recover", self.peer.calls)
        self.peer.fence_available = True
        self.run_checks(1)
        self.assertIn("recover", self.peer.calls)
        self.assertLess(self.peer.calls.index("replication:restore"), self.peer.calls.index("recover"))
        self.assertNotIn("ha-fence", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "standby")
        self.assertFalse(self.controller.grant_primary_lease())

    def test_reachable_host_with_docker_stopped_waits_for_lease_then_fences_replication(self):
        self.arm()
        self.assertTrue(self.controller.grant_primary_lease())
        self.peer.primary.update(
            docker=False, db_reachable=False, writable=False,
            web=False, connector=False, renewable=False,
        )
        self.run_checks(3)
        self.assertEqual(self.controller.state()["phase"], "isolating")
        self.assertEqual(self.controller.status()["isolation"], "Waiting for primary lease to expire")
        self.assertNotIn("ha-fence", self.peer.calls)
        self.assertNotIn("recover", self.peer.calls)
        self.assertFalse(self.controller.grant_primary_lease())
        self.current += ha.ISOLATION_SECONDS * ha.NANOSECONDS
        self.run_checks(1)
        self.assertIn("replication:close", self.peer.calls)
        self.assertNotIn("ha-fence", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "standby")

    def test_running_docker_with_connector_down_is_not_treated_as_healthy_route(self):
        self.arm()
        self.peer.primary.update(web=True, connector=False, renewable=False)
        self.run_checks(3)
        self.assertNotIn("restart-web", self.peer.calls)
        self.assertIn("ha-fence", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "standby")

    def test_standby_reboot_still_waits_out_any_previous_grant(self):
        self.assertTrue(self.controller.grant_primary_lease())
        self.boot = "standby-rebooted"
        self.current = 2 * ha.NANOSECONDS
        self.assertFalse(self.controller.primary_lease_expired())
        self.current = ha.ISOLATION_SECONDS * ha.NANOSECONDS
        self.assertTrue(self.controller.primary_lease_expired())

    def test_quorum_loss_with_healthy_web_pauses_promotion(self):
        self.arm()
        self.peer.primary.update(writable=False, web=True)
        self.peer.primary_https = True
        self.run_checks(5)
        self.assertEqual(self.peer.calls, [])
        self.assertIn("write quorum", self.controller.status()["alerts"][-1]["message"])

    def test_revisions_and_planned_handover(self):
        self.arm()
        with self.assertRaises(FileExistsError):
            self.arm()
        self.controller.request("standby")
        self.run_checks(1)
        self.assertEqual(self.controller.status()["active_host"], "standby")

    def test_tailscale_approval_failure_resumes_from_recoverable_phase(self):
        original = self.peer.approval

        def fail_once(node, approved=None):
            if node == "standby" and approved is True:
                self.peer.approval = original
                raise ha.Unavailable("Simulated approval outage.")
            return original(node, approved)

        self.arm()
        self.peer.approval = fail_once
        self.controller.request("standby")
        self.run_checks(1)
        self.assertEqual(self.controller.state()["phase"], "routing")
        self.assertEqual(self.peer.approvals, {"primary": False, "standby": False})
        self.run_checks(1)
        self.assertEqual(self.peer.calls.count("recover"), 1)
        self.assertEqual(self.peer.calls.count("ha-fence"), 1)
        self.assertEqual(self.controller.status()["active_host"], "standby")

    def test_planned_failback_stops_standby_before_returning_primary(self):
        self.arm()
        self.controller.request("standby")
        self.run_checks(1)
        self.controller.request("primary")
        self.peer.primary_https = True
        self.run_checks(1)
        self.assertEqual(self.controller.status()["active_host"], "primary")
        calls = self.peer.calls
        self.assertLess(calls.index("handover-ready"), calls.index("stop"))
        self.assertLess(calls.index("stop"), calls.index("handover-db"))
        self.assertLess(calls.index("handover-db"), calls.index("ha-return"))
        self.assertLess(calls.index(("standby", False)), calls.index(("primary", True)))

    def test_handback_allows_leases_after_standby_writers_stop(self):
        state = self.controller.state()
        state["owner"] = "standby"
        self.controller.advance(state, "returning")
        self.assertFalse(self.controller.grant_primary_lease())
        self.controller.advance(state, "returning_web")
        self.assertTrue(self.controller.grant_primary_lease())

    def test_replication_rejoin_requires_fresh_fenced_primary(self):
        self.arm()
        with self.assertRaises(ha.Unavailable):
            self.controller.allow_primary_rejoin()
        self.controller.request("standby")
        self.run_checks(1)
        self.controller.allow_primary_rejoin()
        self.assertEqual(self.peer.calls[-2:], ["ha-rejoin-ready", "replication:open"])


if __name__ == "__main__":
    unittest.main()
