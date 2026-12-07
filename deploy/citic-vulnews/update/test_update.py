import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coordinator import Coordinator
from node import MONGO_ROLES, WEB_ROLES, Node
from release import ASSETS, IMAGE_FORMAT, COMPONENTS, UpdateError, digest, image_fingerprint, receive, verified_manifest, write_json

TAG = "citic-vulnews-v1.0.0"
MANIFEST = {"tag": TAG, "mongo_rollback_verified": True, "mongo_version": "7.0.41",
            "images": {component: "new-" + component for component in COMPONENTS}}


class RolloutFixture(Coordinator):
    def __init__(self, path):
        super().__init__({"repository": "example/portal"}, path)
        (path / "downloads").mkdir()
        self.events = []
        self.failed_group = None
        self.leader = "primary"
        self.draining = {}
        self.holds_on = set()
        self.inventory_state = {role: {key: "old-" + key for key in COMPONENTS}
                                if role in WEB_ROLES else {"mongo": "old-mongo"} for role in MONGO_ROLES}

    def check_window(self):
        pass

    def check(self, **kwargs):
        active = "standby" if self.draining.get("primary") == "primary" else "primary"
        return {"publicBackend": active, "nodes": {
            role: {"images": images.copy(), "mongo": {"version": "7.0.40"}}
            for role, images in self.inventory_state.items()
        }}

    def mongo_status(self, **kwargs):
        return self.leader

    def node(self, role, op, **data):
        if op == "hold":
            if data["crawler"]:
                self.holds_on.add(role)
            else:
                self.holds_on.discard(role)
        if op == "idle":
            return True
        if op == "step-down":
            assert role == self.leader
            self.events.append(("step-down", role))
            self.leader = "standby"
        if op == "apply":
            group, reversing = data["group"], data["rollback"]
            self.events.append(("rollback" if reversing else "apply", role, group))
            if group == "mongo":
                assert role != self.leader
            if group == "web":
                assert set(self.draining.items()) == {("primary", role), ("standby", role)}
            if group in self.inventory_state[role]:
                self.inventory_state[role][group] = ("old-" if reversing else "new-") + group
            if self.failed_group == (role, group) and not reversing:
                raise UpdateError("fixture fails after changing the image")
        if op == "mongo":
            return {"crawlerActive": False}
        if op == "drain":
            self.draining[role] = data["target"]
        if op == "ready":
            if self.draining.get(role, data["target"]) != data["target"]:
                raise UpdateError("other backend is still drained")
            self.draining.pop(role, None)
        if op == "route":
            return "standby" if self.draining.get(role) == "primary" else "primary"
        if op == "runtime":
            return {"sessions": 0}
        if op in ("readyz", "legacy"):
            return "primary"


class UpdateTests(unittest.TestCase):
    def test_signatures_and_checksums_reject_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            private = root / "signer"
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(private)], check=True)
            public = private.with_suffix(".pub").read_text().split()
            allowed = root / "allowed"
            allowed.write_text('production namespaces="citic-vulnews-release" ' + " ".join(public[:2]) + "\n")
            entry = root / "candidate"
            entry.write_bytes(b"abc")
            manifest = {
                **MANIFEST, "schema": 1, "compatible_from": ["installed-baseline"],
                "image_format": IMAGE_FORMAT,
                "commits": {key: "a" * 40 for key in ("crawler", "web", "operations")},
                "images": {name: "sha256:" + "b" * 64 for name in COMPONENTS},
                "assets": {name: {"sha256": digest(entry), "size": 3} for name in ASSETS},
            }
            body = root / "release.json"
            write_json(body, manifest)
            subprocess.run(["ssh-keygen", "-Y", "sign", "-f", str(private), "-n",
                            "citic-vulnews-release", str(body)], check=True, capture_output=True)
            self.assertEqual(verified_manifest(root, allowed, TAG), manifest)
            with self.assertRaisesRegex(UpdateError, "Bad checksum"):
                receive(io.BytesIO(b"bad"), root / "asset", 3, digest(entry))
            self.assertFalse((root / "asset").exists())
            body.write_bytes(body.read_bytes() + b" ")
            with self.assertRaisesRegex(UpdateError, "signature"):
                verified_manifest(root, allowed, TAG)

    def test_image_identity_is_portable_across_engine_versions(self):
        common = {"Os": "linux", "Architecture": "amd64", "RootFS": {"Layers": ["sha256:" + "b" * 64]}}
        classic = {**common, "Id": "sha256:config", "Config": {"Entrypoint": ["app"], "User": "", "Tty": False}}
        containerd = {**common, "Id": "sha256:index", "Config": {"Entrypoint": ["app"]}}
        self.assertEqual(image_fingerprint(classic), image_fingerprint(containerd))
        containerd["Config"]["Env"] = ["PORT=9100"]
        self.assertNotEqual(image_fingerprint(classic), image_fingerprint(containerd))

    def test_updates_mongo_secondaries_before_primary_and_web_standby_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = RolloutFixture(Path(tmp))
            before = controller.check()
            changes = {"primary": {"web": True, "mongo": True, "ingress": True, "crawler": True},
                       "standby": {"web": True, "mongo": True, "ingress": True, "crawler": True},
                       "third": {"mongo": True}}
            controller.activate(TAG, changes, MANIFEST, before)
            self.assertEqual(controller.events[:4], [
                ("apply", "third", "mongo"), ("apply", "standby", "mongo"),
                ("step-down", "primary"), ("apply", "primary", "mongo"),
            ])
            self.assertLess(controller.events.index(("apply", "standby", "web")),
                            controller.events.index(("apply", "primary", "web")))
            self.assertEqual(controller.record["current"], TAG)
            self.assertFalse(controller.holds_on)
            self.assertFalse(controller.draining)

    def test_second_web_failure_restores_both_versions(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = RolloutFixture(Path(tmp))
            before = controller.check()
            controller.failed_group = ("primary", "web")
            changes = {"primary": {"web": True}, "standby": {"web": True}, "third": {}}
            with self.assertRaisesRegex(UpdateError, "fixture fails"):
                controller.activate(TAG, changes, MANIFEST, before)
            self.assertEqual(controller.events, [
                ("apply", "standby", "web"), ("apply", "primary", "web"),
                ("rollback", "primary", "web"), ("rollback", "standby", "web"),
            ])
            self.assertEqual(controller.expected(controller.check()["nodes"]), controller.expected(before["nodes"]))
            self.assertEqual(controller.record["failed"], [TAG])
            self.assertIsNone(controller.record["pending"])
            self.assertFalse(controller.draining)
            self.assertFalse(controller.holds_on)

    def test_expired_hold_resumes_only_a_ready_backend(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("NODE=standby\n")
            node = Node({"role": "standby", "project": tmp, "vip": "192.0.2.1"}, root)
            for hold in (node.edge_hold, node.crawler_hold, node.backup_hold):
                write_json(hold, {"boot": "old-boot", "until": 0, "tag": TAG, "target": "standby"})
            with patch("node.hold_is_active", return_value=False), patch.object(
                node, "tls_node", side_effect=UpdateError("offline")
            ), patch.object(node, "backend_state") as switch:
                with self.assertRaisesRegex(UpdateError, "offline"):
                    node.recover_holds()
                switch.assert_not_called()
            self.assertTrue(node.edge_hold.exists())
            self.assertFalse(node.crawler_hold.exists())
            self.assertFalse(node.backup_hold.exists())
            with patch("node.hold_is_active", return_value=False), patch.object(
                node, "tls_node"
            ), patch.object(node, "backend_state") as switch:
                node.recover_holds()
                switch.assert_called_once_with("standby", "ready")
            self.assertFalse(node.edge_hold.exists())

    def test_quorum_validation_blocks_degraded_replica(self):
        status = {"members": [
            {"name": f"mongo-{role}.citic-vulnews.internal:27217",
             "health": 0 if role == "third" else 1, "optime": 1,
             "state": "PRIMARY" if role == "primary" else "SECONDARY"}
            for role in MONGO_ROLES],
            "majority": 2, "journaling": True, "defaultConcern": {"w": "majority", "j": True},
            "fcv": "7.0", "changingFCV": False,
        }
        with self.assertRaisesRegex(UpdateError, "quorum"):
            Coordinator.have_quorum(status)
        self.assertEqual(Coordinator.have_quorum(status, require_all=False), "primary")


if __name__ == "__main__":
    unittest.main()
