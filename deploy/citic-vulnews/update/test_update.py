from contextlib import redirect_stdout
from datetime import datetime
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from coordinator import Coordinator, Deferred, HK, IMMEDIATE_SERVICE, UPDATE_SERVICE, UPDATE_TIMER, main, update_menu
from node import MONGO_ROLES, WEB_ROLES, Node, lock
from install import ENTRY, principal_units, update_service
from release import ASSETS, IMAGE_FORMAT, COMPONENTS, UpdateError, digest, image_fingerprint, receive, verified_manifest, write_json

TAG = "citic-vulnews-v1.0.0"
MANIFEST = {"tag": TAG, "mongo_rollback_verified": True, "mongo_version": "7.0.41",
            "images": {component: "new-" + component for component in COMPONENTS}}


class RolloutFixture(Coordinator):
    def __init__(self, path, *, immediate=False):
        super().__init__({"repository": "example/portal", "window_start": "03:30", "window_end": "05:30"},
                         path, immediate=immediate)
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

    def test_prepare_validates_candidate_compose_through_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / ".env").write_text("NODE=primary\n" + "".join(
                f"{component.upper()}_IMAGE={component}\n" for component in COMPONENTS
            ))
            compose_file = root / "compose.yml"
            compose_file.write_bytes(b"services: {}\n")
            candidate = b"services:\n  web: {}\n"
            node = Node({"role": "primary", "project": tmp, "vip": "192.0.2.1"}, root)
            normalized = b'{"services":{"web":{"ports":[],"networks":{}}}}'
            with (
                patch.object(node, "load_images", return_value=MANIFEST),
                patch.object(node, "operations", return_value={"compose.yml": candidate, "edge.py": b""}),
                patch.object(node, "render_edge", return_value={}),
                patch.object(node, "targets", return_value={"compose.yml": compose_file}),
                patch.object(node, "get_image", side_effect=lambda ref: "new-" + ref),
                patch("node.command", return_value=normalized) as run,
            ):
                self.assertTrue(node.prepare(TAG)["web"])
            self.assertEqual(run.call_args.args[6:8], ("-f", "-"))
            self.assertEqual(run.call_args.kwargs["input"], candidate)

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


class UpdateMenuTests(unittest.TestCase):
    config = {"repository": "example/portal", "window_start": "03:30", "window_end": "05:30"}
    outside = datetime(2026, 12, 8, 12, 0, tzinfo=HK)
    inside = datetime(2026, 12, 8, 3, 30, tzinfo=HK)

    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.state = Path(state.name)
        self.controller = Coordinator(self.config, self.state)

    def menu(self, choices, now):
        with (
            patch("coordinator.dt.datetime") as clock,
            patch("coordinator.sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=choices),
            patch("coordinator.subprocess.run") as systemctl,
            redirect_stdout(io.StringIO()) as output,
        ):
            clock.now.return_value = now
            update_menu(self.controller)
        return systemctl, output.getvalue()

    def test_immediate_menu_starts_background_unit_outside_window(self):
        systemctl, output = self.menu(["1"], self.outside)
        systemctl.assert_called_once_with(
            ["/usr/bin/systemctl", "start", "--no-block", IMMEDIATE_SERVICE], timeout=15, check=True,
        )
        self.assertIn(IMMEDIATE_SERVICE, output)

    def test_window_menu_starts_regular_unit_inside_window(self):
        systemctl, _ = self.menu(["2"], self.inside)
        systemctl.assert_called_once_with(
            ["/usr/bin/systemctl", "start", "--no-block", UPDATE_SERVICE], timeout=15, check=True,
        )

    def test_window_menu_only_shows_timer_outside_window(self):
        systemctl, output = self.menu(["2"], self.outside)
        systemctl.assert_called_once()
        args, kwargs = systemctl.call_args
        self.assertEqual(args[0], ["/usr/bin/systemctl", "list-timers", "--all", "--full", "--no-pager", UPDATE_TIMER])
        self.assertEqual(kwargs["env"]["TZ"], "Asia/Hong_Kong")
        self.assertIn("自動更新排程", output)
        self.assertFalse(self.controller.status_file.exists())

    def test_cancel_has_no_effect_after_invalid_input_or_terminal_close(self):
        for choices in (["mistyped", "0"], [EOFError()], [KeyboardInterrupt()]):
            with self.subTest(choices=choices):
                systemctl, output = self.menu(choices, self.outside)
                systemctl.assert_not_called()
                self.assertIn("已取消", output)
                self.assertFalse(self.controller.status_file.exists())

    def test_menu_rejects_noninteractive_input(self):
        with patch("coordinator.sys.stdin.isatty", return_value=False), patch("builtins.input") as prompt:
            with self.assertRaisesRegex(UpdateError, "interactive terminal"):
                update_menu(self.controller)
        prompt.assert_not_called()

    def test_automatic_and_manual_worker_use_the_same_lock_without_a_prompt(self):
        settings = self.state / "controller.json"
        write_json(settings, self.config)
        with (
            patch("coordinator.CONFIG", settings),
            patch("coordinator.STATE", self.state),
            patch("coordinator.os.geteuid", return_value=0),
            patch("coordinator.os.umask"),
            patch("builtins.input") as prompt,
            patch.object(Coordinator, "run", autospec=True) as run,
            redirect_stdout(io.StringIO()),
        ):
            with lock(self.state / "controller.lock"):
                for command in ("run", "run-now"):
                    with self.assertRaisesRegex(UpdateError, "Busy: controller.lock"):
                        main([command])
            run.assert_not_called()
            for command, expected in (("run", False), ("run-now", True)):
                with self.subTest(command=command):
                    main([command])
                    self.assertEqual(run.call_args.args[0].immediate, expected)
        prompt.assert_not_called()

    def test_window_end_only_defers_the_regular_worker(self):
        with patch("coordinator.dt.datetime") as clock:
            clock.now.return_value = self.inside
            self.controller.check_window()
            clock.now.return_value = self.inside.replace(hour=5)
            with self.assertRaises(Deferred):
                self.controller.check_window()
            Coordinator(self.config, self.state, immediate=True).check_window()

    def test_immediate_worker_keeps_release_and_same_day_backup_checks(self):
        controller = Coordinator(self.config, self.state, immediate=True)
        with (
            patch.object(controller, "check") as check,
            patch.object(controller, "eligible") as eligible,
            patch.object(controller, "stage") as stage,
            redirect_stdout(io.StringIO()),
        ):
            check.side_effect = UpdateError("Tonight's encrypted backup is missing")
            with self.assertRaisesRegex(Deferred, "encrypted backup is missing"):
                controller.run()
            check.assert_called_once_with(tonight=True)
            eligible.assert_not_called()
            check.side_effect = None
            eligible.return_value = None
            controller.run()
            self.assertEqual(controller.record["last"], "No approved compatible release")
            eligible.side_effect = UpdateError("Release signature did not verify")
            with self.assertRaisesRegex(UpdateError, "signature did not verify"):
                controller.run()
            stage.assert_not_called()
        self.assertIsNone(controller.record["pending"])

    def test_immediate_worker_runs_all_phases_outside_window(self):
        controller = RolloutFixture(self.state, immediate=True)
        changes = {"primary": {"web": True, "mongo": True},
                   "standby": {"web": True, "mongo": True}, "third": {"mongo": True}}
        manifest = {**MANIFEST, "images": {
            **MANIFEST["images"], "crawler": "old-crawler", "ingress": "old-ingress",
        }}
        with (
            patch.object(RolloutFixture, "check_window", Coordinator.check_window),
            patch("coordinator.dt.datetime") as clock,
            patch.object(controller, "eligible", return_value=({}, self.state, manifest)),
            patch.object(controller, "stage", return_value=changes),
            redirect_stdout(io.StringIO()),
        ):
            clock.now.return_value = self.outside
            controller.run()
        self.assertEqual(controller.record["current"], TAG)
        self.assertIn(("step-down", "primary"), controller.events)
        self.assertFalse(controller.holds_on)

    def test_installer_keeps_automatic_service_and_timer_separate(self):
        for controller in (True, False):
            with self.subTest(controller=controller), patch("install.unit") as register:
                principal_units(controller)
                units = {args[0]: args[1] for args, _ in register.call_args_list}
                self.assertEqual("update-now.service" in units, controller)
                if controller:
                    self.assertIn(f"ExecStart={ENTRY} run\n", units["update.service"])
                    self.assertIn(f"ExecStart={ENTRY} run-now\n", units["update-now.service"])
                    self.assertNotIn("[Install]", units["update-now.service"])
                    self.assertNotIn("update-now.service", units["update.timer"])
                    self.assertIn("03:30:00 Asia/Hong_Kong", units["update.timer"])


if __name__ == "__main__":
    unittest.main()
