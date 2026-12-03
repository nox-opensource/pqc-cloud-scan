import contextlib
import io
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from tests.core_fixture import RULES, install
from tests.helpers import FakeAdapter, FakeRunner, TempRules
from pqcscan import registry
from pqcscan.preflight import Scope

import scan


class CliTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._iso.__exit__(None, None, None)
        self.tmp.cleanup()

    def run_cli(self, argv, **kw):
        responses, errors = install(**kw)
        runner = FakeRunner(responses, errors)
        buf = io.StringIO()
        with TempRules(RULES), mock.patch.object(scan, "make_runner", return_value=runner), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            code = scan.main(argv)
        return code, buf.getvalue()

    def test_exit_3_with_grant_text_when_probe_denied(self):
        code, out = self.run_cli(["preflight", "--clouds", "aws"], cert_error=("access_denied", "AccessDenied"))
        self.assertEqual(code, 3)
        self.assertIn("grant acm:ListCertificates", out)
        self.assertIn("STOP", out)

    def test_exit_4_when_identity_can_write(self):
        code, out = self.run_cli(["scan", "--clouds", "aws", "--out", self.tmp.name], can_write="yes")
        self.assertEqual(code, 4)
        self.assertFalse((Path(self.tmp.name) / "findings.json").exists())

    def test_allow_write_identity_proceeds(self):
        code, _ = self.run_cli(["scan", "--clouds", "aws", "--out", self.tmp.name, "--allow-write-identity"],
                               can_write="yes")
        self.assertEqual(code, 0)

    def test_continue_without_permissions_skips(self):
        code, _ = self.run_cli(["scan", "--clouds", "aws", "--out", self.tmp.name, "--continue-without-permissions"],
                               cert_error=("access_denied", "AccessDenied"))
        self.assertEqual(code, 0)
        cov = json.loads((Path(self.tmp.name) / "coverage.json").read_text())
        self.assertIn("skipped: missing permission", [c["reason"] for c in cov])

    def test_exit_5_when_not_signed_in(self):
        code, out = self.run_cli(["preflight", "--clouds", "aws"], lb_error=("not_signed_in", "expired"))
        self.assertEqual(code, 5)

    def test_gcp_impersonation_chain_reaches_runner_env(self):
        args = scan.parse_args(["scan", "--gcp-all-projects",
                                "--gcp-impersonate", "a@p.iam.gserviceaccount.com,b@p.iam.gserviceaccount.com"])
        env = scan.make_runner(args).env()
        self.assertEqual(env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"],
                         "a@p.iam.gserviceaccount.com,b@p.iam.gserviceaccount.com")
        self.assertEqual(scan.requested_clouds(args), ["gcp"])

    def test_named_scope_limits_clouds(self):
        args = scan.parse_args(["scan", "--aws-profile", "prod"])
        self.assertEqual(scan.requested_clouds(args), ["aws"])
        args = scan.parse_args(["scan", "--gcp-all-projects", "--azure-subscription", "s1"])
        self.assertEqual(scan.requested_clouds(args), ["gcp", "azure"])
        args = scan.parse_args(["scan", "--clouds", "azure", "--aws-profile", "prod"])
        self.assertEqual(scan.requested_clouds(args), ["azure"])

    def add_cloud(self, name, **kw):
        """A second cloud with no collectors, registered after install() has set up aws."""
        registry.register_adapter(FakeAdapter(name, scopes=[Scope(cloud=name, id=f"{name}-1", label=f"{name} scope")],
                                              **kw))

    def run_two_clouds(self, argv, **gcp_kw):
        responses, errors = install()
        self.add_cloud("gcp", **gcp_kw)
        runner = FakeRunner(responses, errors)
        buf = io.StringIO()
        with TempRules(RULES), mock.patch.object(scan, "make_runner", return_value=runner), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            code = scan.main(argv)
        return code, buf.getvalue()

    def test_nothing_named_skips_a_cloud_that_is_not_signed_in(self):
        code, out = self.run_two_clouds(["preflight"], identity_error=("not_signed_in", "Reauthentication required"))
        self.assertEqual(code, 0, out)
        self.assertIn("[GCP] gcp scope skipped, no cloud was named (not_signed_in): Reauthentication required", out)
        self.assertIn("run the login command", out)
        self.assertIn("Result: ready to scan.", out)
        code, out = self.run_two_clouds(["scan", "--out", self.tmp.name], identity_error=("not_signed_in", "expired"))
        self.assertEqual(code, 0, out)
        pre = json.loads((Path(self.tmp.name) / "preflight.json").read_text())
        self.assertEqual([k["cloud"] for k in pre["skipped"]], ["gcp"])
        self.assertEqual([c["scope"]["cloud"] for c in pre["checks"]], ["aws"])

    def test_nothing_named_skips_a_cloud_whose_cli_is_missing(self):
        code, out = self.run_two_clouds(["preflight"], available=False)
        self.assertEqual(code, 0, out)
        self.assertIn("[GCP] skipped, no cloud was named (not_installed): the gcp CLI is not installed", out)

    def test_named_cloud_that_is_not_signed_in_still_stops(self):
        for argv in (["preflight", "--clouds", "aws,gcp"], ["preflight", "--clouds", "gcp"]):
            code, out = self.run_two_clouds(argv, identity_error=("not_signed_in", "expired"))
            self.assertEqual(code, 5, out)
            self.assertNotIn("skipped", out)

    def test_nothing_named_and_nothing_ready_exits_5(self):
        responses, errors = install()
        registry.clear()
        self.add_cloud("aws", identity_error=("not_signed_in", "expired"))
        self.add_cloud("gcp", available=False)
        runner = FakeRunner(responses, errors)
        buf = io.StringIO()
        with TempRules(RULES), mock.patch.object(scan, "make_runner", return_value=runner), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            code = scan.main(["preflight"])
        self.assertEqual(code, 5)
        self.assertIn("No cloud is ready to scan", buf.getvalue())

    def test_identity_error_shows_the_real_error_without_a_sign_in_hint(self):
        code, out = self.run_two_clouds(["preflight", "--clouds", "gcp"],
                                        identity_error=("access_denied", "PERMISSION_DENIED: project not visible"))
        self.assertEqual(code, 5)
        self.assertIn("Couldn't check the identity (access_denied): PERMISSION_DENIED: project not visible", out)
        self.assertNotIn("Not signed in", out)
        self.assertNotIn("run the login command", out)
        code, out = self.run_two_clouds(["preflight", "--clouds", "gcp"], identity_error=("not_signed_in", "expired"))
        self.assertIn("Not signed in: expired", out)
        self.assertIn("run the login command", out)

    def all_profiles_cli(self, argv):
        responses, errors = install()
        registry.clear()
        install()  # collectors
        registry.register_adapter(FakeAdapter("aws", ops=[("sts", "get-caller-identity")], scopes=[
            Scope(cloud="aws", id="111122223333", label="prod (111122223333)", profile="prod", regions=["r1"]),
            Scope(cloud="aws", id="444455556666", label="dev (444455556666)", profile="dev", regions=["r1"]),
            Scope(cloud="aws", id="111122223333", label="prod-readonly (111122223333)", profile="prod-readonly",
                  regions=["r1"]),
            Scope(cloud="aws", id="", label="old", profile="old", status="sign-in expired")]))
        buf = io.StringIO()
        with TempRules(RULES), mock.patch.object(scan, "make_runner", return_value=FakeRunner(responses, errors)), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            code = scan.main(argv)
        return code, buf.getvalue()

    def test_all_aws_profiles_scans_each_account_once_and_names_what_it_skipped(self):
        code, out = self.all_profiles_cli(["scan", "--aws-all-profiles", "--out", self.tmp.name])
        self.assertEqual(code, 0, out)
        run = json.loads((Path(self.tmp.name) / "run.json").read_text())
        self.assertEqual([(s["id"], s["profile"]) for s in run["scopes"]],
                         [("111122223333", "prod"), ("444455556666", "dev")])
        self.assertIn("[AWS] old skipped, sign-in expired (not_signed_in)", out)
        self.assertIn("run the login command", out)
        self.assertIn("[AWS] prod-readonly (111122223333) skipped, same account (duplicate): "
                      "account 111122223333 is already scanned through profile prod", out)
        self.assertIn("Scanned: AWS 2 accounts", out)

    def test_plan_prints_one_scan_per_scope_and_combine_merges_them(self):
        run_dir = Path(self.tmp.name) / "run"
        code, out = self.all_profiles_cli(["plan", "--aws-all-profiles", "--mode", "verbose", "--out", str(run_dir)])
        self.assertEqual(code, 0, out)
        lines = [l for l in out.splitlines() if l.startswith("python3 ")]
        self.assertEqual(len(lines), 3)  # two accounts, then combine
        self.assertIn("scan --clouds aws --aws-profile prod --mode verbose --out", lines[0])
        self.assertIn("--aws-profile dev", lines[1])
        self.assertIn(f"combine {run_dir} --mode verbose", lines[2])
        self.assertIn("# skipped: AWS old (sign-in expired)", out)
        # every printed command passes the read-only guard as it stands
        from pqcscan.guard_rules import check_bash
        for l in lines:
            self.assertTrue(check_bash(l.split("   # ")[0], str(Path(scan.__file__).resolve().parents[1]))[0], l)
        # run the two scans the way the plan says, then combine
        for profile, acct in (("prod", "111122223333"), ("dev", "444455556666")):
            code, out = self.all_profiles_cli(["scan", "--clouds", "aws", "--aws-profile", profile, "--mode", "verbose",
                                               "--out", str(run_dir / f"aws-{profile}")])
            self.assertEqual(code, 0, out)
            self.assertIn(f"Result for {profile}: 0 on the NSA inventory list · 2 urgent · 1 later · 0 unknown · "
                          f"1 safe or hybrid · 0 checks not run", out)
        buf = io.StringIO()
        with TempRules(RULES), mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            code = scan.main(["combine", str(run_dir), "--mode", "verbose"])
        self.assertEqual(code, 0)
        self.assertIn("Scanned: AWS 2 accounts", buf.getvalue())
        self.assertIn("| Classical key exchange (TLS endpoints, VPNs, SFTP) | 4 | 0 | 0 | 4 |", buf.getvalue())
        self.assertTrue((run_dir / "combined" / "report.md").exists())
        combined = json.loads((run_dir / "combined" / "findings.json").read_text())
        self.assertEqual(len(combined), 6)

    def test_plan_stops_like_the_access_check(self):
        code, out = self.run_cli(["plan", "--clouds", "aws"], can_write="yes")
        self.assertEqual(code, 4)
        self.assertNotIn("python3 ", out)

    def test_combine_without_results_is_a_usage_error(self):
        err = io.StringIO()
        with mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stderr(err):
            self.assertEqual(scan.main(["combine", self.tmp.name]), 2)

    def test_all_aws_profiles_names_only_aws(self):
        args = scan.parse_args(["scan", "--aws-all-profiles"])
        self.assertEqual(scan.requested_clouds(args), ["aws"])
        self.assertFalse(scan.nothing_named(args))

    def test_aws_profile_is_repeatable(self):
        args = scan.parse_args(["scan", "--aws-profile", "prod", "--aws-profile", "dev"])
        self.assertEqual(args.aws_profile, ["prod", "dev"])

    def test_list_shows_scopes_whose_sign_in_expired(self):
        responses, errors = install()
        registry.clear()
        registry.register_adapter(FakeAdapter("aws", scopes=[
            Scope(cloud="aws", id="111122223333", label="prod (111122223333)", profile="prod"),
            Scope(cloud="aws", id="", label="old", profile="old", status="sign-in expired")]))
        buf = io.StringIO()
        with mock.patch.object(scan, "make_runner", return_value=FakeRunner(responses, errors)), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            self.assertEqual(scan.main(["list", "--clouds", "aws"]), 0)
        out = buf.getvalue()
        self.assertIn("111122223333  prod (111122223333)", out)
        self.assertIn("  old  (sign-in expired)\n    run the login command", out)
        buf = io.StringIO()
        with mock.patch.object(scan, "make_runner", return_value=FakeRunner(responses, errors)), \
                mock.patch.object(registry, "load_clouds", lambda: None), contextlib.redirect_stdout(buf):
            scan.main(["list", "--clouds", "aws", "--json"])
        got = json.loads(buf.getvalue())["aws"]["scopes"]
        self.assertEqual([(s["label"], s["status"], s.get("hint")) for s in got],
                         [("prod (111122223333)", "", None), ("old", "sign-in expired", "run the login command")])

    def parse_error(self, argv):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
            scan.parse_args(argv)
        return cm.exception.code, err.getvalue()

    def test_max_workers_must_be_at_least_one(self):
        for bad in ("0", "-3", "x"):
            code, err = self.parse_error(["scan", "--max-workers", bad])
            self.assertEqual(code, 2, bad)
            self.assertIn("--max-workers", err)
        self.assertEqual(scan.parse_args(["scan", "--max-workers", "1"]).max_workers, 1)

    def test_unknown_cloud_is_a_usage_error(self):
        for argv in (["scan", "--clouds", "aws,oracle"], ["list", "--clouds", "ibm"], ["preflight", "--clouds", ","]):
            code, err = self.parse_error(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("--clouds", err)

    def test_created_results_folder_is_private_and_git_ignored(self):
        out = Path(self.tmp.name) / "new" / "run"
        code, _ = self.run_cli(["scan", "--clouds", "aws", "--out", str(out)])
        self.assertEqual(code, 0)
        self.assertEqual((out / ".gitignore").read_text(), "*\n")
        self.assertEqual(stat.S_IMODE(os.stat(out).st_mode), 0o700)
        # an existing folder the user chose is left as it is
        code, _ = self.run_cli(["scan", "--clouds", "aws", "--out", self.tmp.name])
        self.assertEqual(code, 0)
        self.assertFalse((Path(self.tmp.name) / ".gitignore").exists())

    def test_writes_output_files(self):
        code, out = self.run_cli(["scan", "--clouds", "aws", "--mode", "verbose", "--out", self.tmp.name])
        self.assertEqual(code, 0)
        for name in ("summary.md", "report.md", "findings.json", "inventory.json", "coverage.json",
                     "preflight.json", "run.json"):
            self.assertTrue((Path(self.tmp.name) / name).exists(), name)
        self.assertIn("# Post-quantum exposure: summary", out)


if __name__ == "__main__":
    unittest.main()
