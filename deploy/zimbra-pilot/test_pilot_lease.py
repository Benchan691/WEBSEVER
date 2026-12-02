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
                  "ca_file": "test-ca", "token_file": str(token)}
        response = io.BytesIO(json.dumps({"valid_for": 15}).encode())
        response.status = 200
        with patch.object(pilot_lease, "boottime", return_value=123), \
             patch.object(pilot_lease, "boot_id", return_value="boot-a"), \
             patch.object(pilot_lease.ssl, "create_default_context"), \
             patch.object(pilot_lease.urllib.request, "build_opener") as opener:
            opener.return_value.open.return_value = contextlib.nullcontext(response)
            grant = pilot_lease.renew(config)
        self.assertEqual(grant, {"boot_id": "boot-a", "expires_at": 15_000_000_123})

    def test_inaccessible_authority_denies_renewal(self):
        self.assertIsNone(pilot_lease.renew({"url": "http://pilot.example/internal/primary-lease"}))


if __name__ == "__main__":
    unittest.main()
