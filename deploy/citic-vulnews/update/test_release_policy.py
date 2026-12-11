import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

from release import ASSETS, COMPONENTS, IMAGE_FORMAT, UpdateError, write_json
from release_policy import check_mongo_schema, check_upgrade_path, latest_release

spec = importlib.util.spec_from_file_location("publisher", Path(__file__).with_name("publish-release.py"))
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)

BASE = "installed-baseline"
V1 = "citic-vulnews-v1.0.0"
V11 = "citic-vulnews-v1.1.0"
V111 = "citic-vulnews-v1.1.1"
PLANS = {"changed": True, "migration": "Backfill new field in batches",
         "rollback": "Restore old reader and retain the original field"}


def entry(tag, *, draft=False, prerelease=False):
    return {"tag_name": tag, "draft": draft, "prerelease": prerelease}


class ReleasePolicyTests(unittest.TestCase):
    def test_all_pages_and_numeric_versions_without_unrelated_releases(self):
        pages = [[entry("citic-vulnews-v1.9.0"), entry("v12.0.0"), entry("citic-vulnews-v2.0.0", draft=True)],
                 [entry("citic-vulnews-v1.10.0"), entry("citic-vulnews-v2.0.0", prerelease=True),
                  entry("citic-vulnews-v3.0.0-rc1"), entry(V111)]]
        with patch("release_policy.subprocess.check_output", return_value=json.dumps(pages)) as api:
            self.assertEqual(latest_release(), "citic-vulnews-v1.10.0")
        self.assertIn("--paginate", api.call_args.args[0])
        self.assertIn("--slurp", api.call_args.args[0])

    def test_no_published_versions_requires_the_initial_baseline(self):
        with patch("release_policy.subprocess.check_output", return_value="[[]]"):
            check_upgrade_path(V1, [BASE])
            with self.assertRaisesRegex(UpdateError, BASE):
                check_upgrade_path(V11, [V1])

    def test_api_failure_must_not_look_like_a_first_release(self):
        with patch("release_policy.subprocess.check_output", side_effect=subprocess.CalledProcessError(1, "gh")):
            with self.assertRaisesRegex(UpdateError, "GitHub"):
                check_upgrade_path(V1, [BASE])
        for data in ("not JSON", "[]", "{}", "[{}]", "[[{}]]"):
            with self.subTest(data=data), patch("release_policy.subprocess.check_output", return_value=data):
                with self.assertRaisesRegex(UpdateError, "GitHub"):
                    check_upgrade_path(V1, [BASE])

    def test_original_v110_omission_is_blocked(self):
        with patch("release_policy.latest_release", return_value=V1):
            with self.assertRaisesRegex(UpdateError, V1):
                check_upgrade_path(V11, [BASE])
            check_upgrade_path(V11, [BASE, V1])

    def test_invalid_source_lists_and_stale_target_tags(self):
        with patch("release_policy.latest_release", return_value=V11):
            for sources in (None, V11, [], [V11, 1], [V11, "v1.0.0"], [V11, V111]):
                with self.subTest(sources=sources), self.assertRaisesRegex(UpdateError, "compatible_from"):
                    check_upgrade_path(V111, sources)
            for tag in (V11, V1):
                with self.subTest(tag=tag), self.assertRaisesRegex(UpdateError, "newer"):
                    check_upgrade_path(tag, [BASE])

    def test_schema_declaration_and_both_plans_are_required(self):
        for schema in (None, {}, {"changed": "false"}, {"changed": True}, {**PLANS, "migration": " "},
                       {**PLANS, "rollback": None}, {**PLANS, "changed": False}):
            with self.subTest(schema=schema), self.assertRaisesRegex(UpdateError, "mongo_schema"):
                check_mongo_schema(schema)
        check_mongo_schema({"changed": False})
        check_mongo_schema(PLANS)


class PublisherTests(unittest.TestCase):
    def setUp(self):
        self.body = {
            "tag": V111, "schema": 1, "image_format": IMAGE_FORMAT, "compatible_from": [BASE, V1],
            "mongo_schema": {"changed": False}, "mongo_version": "7.0.40", "mongo_rollback_verified": False,
            "commits": {key: "a" * 40 for key in ("crawler", "web", "operations")},
            "images": {key: "sha256:" + "b" * 64 for key in COMPONENTS},
            "assets": {name: {"sha256": hashlib.sha256(b"ok").hexdigest(), "size": 2} for name in ASSETS},
        }
        self.events = []

    def fake_gh(self, action, *args, **kwargs):
        self.events.append(action)
        if action == "view":
            return "true"
        if action == "download":
            root = Path(args[args.index("--dir") + 1])
            if args[-1] == "release.json":
                write_json(root / "release.json", self.body)
            else:
                for name in ASSETS:
                    (root / name).write_bytes(b"ok")

    def approve(self, *flags, latest=V1):
        def record_sign(cmd, **kwargs):
            self.assertEqual(cmd[:3], ["ssh-keygen", "-Y", "sign"])
            self.events.append("sign")

        with patch.object(publisher, "gh", self.fake_gh), patch("release_policy.latest_release", return_value=latest), \
                patch("sys.argv", ["publish-release.py", V111, "--key", "unused", *flags]), \
                patch("subprocess.run", side_effect=record_sign):
            publisher.main()

    def test_new_release_while_draft_waits_blocks_signing_and_publication(self):
        with self.assertRaisesRegex(UpdateError, V11):
            self.approve(latest=V11)
        self.assertEqual(self.events, ["view", "download", "download"])

    def test_schema_change_requires_review_before_signing(self):
        self.body["mongo_schema"] = PLANS
        with self.assertRaisesRegex(UpdateError, "--confirm-mongo-plans"):
            self.approve()
        self.assertEqual(self.events, ["view", "download"])
        self.approve("--confirm-mongo-plans")
        self.assertEqual(self.events[-3:], ["sign", "upload", "edit"])

    def test_confirmation_cannot_bypass_missing_plan_or_corrupt_artifact(self):
        self.body["mongo_schema"] = {**PLANS, "rollback": ""}
        with self.assertRaisesRegex(UpdateError, "rollback"):
            self.approve("--confirm-mongo-plans")
        self.body["mongo_schema"] = PLANS
        self.body["assets"]["web.tar.gz"]["sha256"] = "a" * 64
        with self.assertRaisesRegex(UpdateError, "checksum"):
            self.approve("--confirm-mongo-plans")
        self.assertNotIn("sign", self.events)

    def test_no_schema_change_uses_original_signing_command(self):
        self.approve()
        self.assertEqual(self.events[-3:], ["sign", "upload", "edit"])

    def test_schema_review_does_not_override_mongo_binary_checks(self):
        self.body["mongo_schema"] = PLANS
        self.body["mongo_version"] = "8.0.0"
        with self.assertRaisesRegex(UpdateError, "7.0 patch"):
            self.approve("--confirm-mongo-plans")
        self.body["mongo_version"] = "7.0.40"
        self.body["mongo_rollback_verified"] = "false"
        with self.assertRaisesRegex(UpdateError, "rollback information"):
            self.approve("--confirm-mongo-plans")
        self.assertNotIn("sign", self.events)
