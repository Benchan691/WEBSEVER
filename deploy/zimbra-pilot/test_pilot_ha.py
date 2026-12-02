"""Offline policy simulations. No server, Docker, or cloud credentials are used."""
import importlib.machinery
import importlib.util
from pathlib import Path
import tempfile
import unittest


loader = importlib.machinery.SourceFileLoader("pilot_ha", str(Path(__file__).with_name("pilot-ha")))
spec = importlib.util.spec_from_loader(loader.name, loader)
ha = importlib.util.module_from_spec(spec)
loader.exec_module(ha)


class SimulatedHost:
    def __init__(self):
        self.primary = {"protocol": 1, "db_reachable": True, "writable": True, "web": False,
                        "replication": "Both copies current", "maintenance": False}
        self.primary_https = False
        self.vcenter = False
        self.local = {"recoverable": True, "writable": False, "replication": "Local secondary"}
        self.approvals = {"primary": True, "standby": False}
        self.calls = []

    def peer_health(self):
        return self.primary

    def local_health(self):
        return self.local

    def https_ready(self):
        return self.primary_https or self.approvals["standby"]

    def vcenter_proof(self):
        self.calls.append("vcenter")
        return self.vcenter

    def peer(self, operation, **kwargs):
        self.calls.append(operation)
        return {"ha-fence": "fenced", "restart-web": "restarted", "ha-start": "ready",
                "ha-return": "ready"}.get(operation, "")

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

    def run_checks(self, count):
        for _ in range(count):
            self.controller.tick()

    def arm(self):
        self.controller.update({"revision": 0, "mode": "automatic", "failure_threshold": 3})

    def test_alert_only_stops_before_any_action(self):
        self.run_checks(5)
        self.assertEqual(self.peer.calls, [])
        self.assertIn("HTTPS failed", self.controller.status()["alerts"][-1]["message"])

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

    def test_unknown_vcenter_state_cannot_allow_takeover(self):
        self.arm()
        self.peer.primary = None
        self.run_checks(4)
        self.assertNotIn("recover", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "primary")
        self.assertEqual(self.controller.status()["isolation"], "Unverified")

    def test_confirmed_power_off_allows_takeover(self):
        self.arm()
        self.peer.primary = None
        self.peer.vcenter = True
        self.run_checks(3)
        self.assertIn("recover", self.peer.calls)
        self.assertNotIn("ha-fence", self.peer.calls)
        self.assertEqual(self.controller.status()["active_host"], "standby")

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

    def test_power_proof_requires_fresh_connected_vm_runtime_and_identity(self):
        runtime = {"connectionState": "connected", "hostConnectionState": "connected",
                   "powerState": "poweredOff", "vmFailoverInProgress": False}
        self.assertTrue(ha.verified_power_off(runtime, "vm-uuid", "vm-uuid"))
        self.assertFalse(ha.verified_power_off(runtime, "different", "vm-uuid"))
        for key in runtime:
            with self.subTest(key=key):
                self.assertFalse(ha.verified_power_off({**runtime, key: None}, "vm-uuid", "vm-uuid"))


if __name__ == "__main__":
    unittest.main()
