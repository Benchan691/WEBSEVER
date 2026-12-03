import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import pilot_lease


class LeaseTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name)

    def test_permit_is_bound_to_boot_and_expires(self):
        grant = self.home / "permit"
        pilot_lease.atomic_json(grant, {"boot_id": "boot-a", "expires_at": 100}, durable=False)
        for boot, current, valid in (("boot-a", 99, True), ("boot-a", 100, False), ("boot-b", 99, False)):
            with self.subTest(boot=boot, current=current):
                with patch.object(pilot_lease, "boot_id", return_value=boot), \
                     patch.object(pilot_lease, "boottime", return_value=current):
                    self.assertEqual(pilot_lease.lease_valid(grant), valid)

    def test_fenced_primary_cannot_renew(self):
        (self.home / "state").mkdir()
        (self.home / "role").write_text("active\n")
        self.assertTrue(pilot_lease.eligible(self.home))
        (self.home / "state/primary-fenced").touch()
        self.assertFalse(pilot_lease.eligible(self.home))

    def test_expiration_starts_before_request(self):
        token = self.home / "token"
        token.write_text("test-token")
        config = {"url": "https://pilot.example/internal/primary-lease",
                  "ca_file": "test-ca", "token_file": str(token),
                  "service": "svc:testnews",
                  "health_url": "https://testnews.example.ts.net/healthz",
                  "expected_node": "testnews-primary"}
        response = io.BytesIO(json.dumps({"valid_for": 15}).encode())
        response.status = 200
        with patch.object(pilot_lease, "boottime", return_value=123), \
             patch.object(pilot_lease, "boot_id", return_value="boot-a"), \
             patch.object(pilot_lease, "eligible", return_value=True), \
             patch.object(pilot_lease, "primary_status", return_value={"renewable": True}), \
             patch.object(pilot_lease.ssl, "create_default_context"), \
             patch.object(pilot_lease.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = contextlib.nullcontext(response)
            grant = pilot_lease.renew(self.home, config)
        self.assertEqual(grant, {"boot_id": "boot-a", "expires_at": 15_000_000_123})

    def test_docker_down_disables_all_primary_health_and_lease_renewal(self):
        with patch.object(pilot_lease, "docker_available", return_value=False), \
             patch.object(pilot_lease, "mongo_status") as mongo, \
             patch.object(pilot_lease, "connector_ready") as connector, \
             patch.object(pilot_lease, "ingress_ready") as ingress:
            status = pilot_lease.primary_status(self.home, {})
        self.assertFalse(status["renewable"])
        self.assertFalse(status["db_reachable"])
        self.assertFalse(status["maintenance"])
        mongo.assert_not_called()
        connector.assert_not_called()
        ingress.assert_not_called()

    def test_lease_is_not_renewed_if_the_pilot_connector_is_not_healthy(self):
        with patch.object(pilot_lease, "eligible", return_value=True), \
             patch.object(pilot_lease, "primary_status", return_value={"renewable": False}), \
             patch.object(pilot_lease.urllib.request, "build_opener") as opener:
            self.assertIsNone(pilot_lease.renew(self.home, {
                "url": "https://pilot.example/internal/primary-lease",
            }))
        opener.assert_not_called()

    def test_simultaneous_health_probes_are_serialized_without_reporting_failure(self):
        lock_calls = []

        def busy_lock(*_args):
            lock_calls.append(True)
            raise BlockingIOError

        with patch.object(pilot_lease, "docker_available", return_value=True), \
             patch.object(pilot_lease.fcntl, "flock", side_effect=busy_lock), \
             patch.object(pilot_lease.time, "monotonic", side_effect=(1, 2, 3)), \
             patch.object(pilot_lease.time, "sleep"), \
             patch.object(pilot_lease, "mongo_status") as mongo:
            status = pilot_lease.primary_status(self.home, {})
        self.assertTrue(status["health_busy"])
        self.assertFalse(status["renewable"])
        mongo.assert_not_called()
        self.assertEqual(len(lock_calls), 2)

    def test_inaccessible_authority_denies_renewal(self):
        with patch.object(pilot_lease, "eligible", return_value=True), \
             patch.object(pilot_lease, "primary_status", return_value={"renewable": True}):
            self.assertIsNone(pilot_lease.renew(self.home, {"url": "http://pilot.example/internal/primary-lease"}))


if __name__ == "__main__":
    unittest.main()
