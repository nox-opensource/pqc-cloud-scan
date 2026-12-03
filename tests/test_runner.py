import subprocess
import unittest
from unittest import mock

from tests.helpers import FakeAdapter
from pqcscan import registry
from pqcscan.errors import CallError, NotAllowed
from pqcscan.runner import Runner, classify_error


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self._iso = registry.isolated()
        self._iso.__enter__()
        registry.clear()
        registry.register_adapter(FakeAdapter("aws", ops=[("sts", "get-caller-identity")]))
        registry.register_adapter(FakeAdapter("azure", ops=[("rest",)]))
        registry.register_adapter(FakeAdapter("gcp", ops=[("compute", "project-info", "describe")]))

        @registry.collector(cloud="aws", name="aws.t", service="kms", regional=True,
                            operations=[("kms", "list-keys")], permissions=["kms:ListKeys"],
                            probe=["kms", "list-keys"])
        def _c(ctx, region):
            return []

    def tearDown(self):
        self._iso.__exit__(None, None, None)

    def test_rejects_undeclared_operation(self):
        with mock.patch("subprocess.run") as run:
            with self.assertRaises(NotAllowed):
                Runner().run("aws", ["kms", "schedule-key-deletion", "--key-id", "x"])
            run.assert_not_called()

    def test_appends_output_flags(self):
        done = subprocess.CompletedProcess([], 0, stdout='{"Keys": []}', stderr="")
        with mock.patch("subprocess.run", return_value=done) as run:
            out = Runner().run("aws", ["kms", "list-keys"])
        self.assertEqual(out, {"Keys": []})
        self.assertEqual(run.call_args[0][0], ["aws", "kms", "list-keys", "--output", "json"])

    def test_gcloud_projection_keeps_its_own_format(self):
        done = subprocess.CompletedProcess([], 0, stdout='{"commonInstanceMetadata": {"items": []}}', stderr="")
        fmt = "--format=json(commonInstanceMetadata.items.filter(\"key=(ssh-keys enable-oslogin)\"))"
        with mock.patch("subprocess.run", return_value=done) as run:
            Runner().run("gcp", ["compute", "project-info", "describe", fmt, "--project", "p"])
        self.assertEqual(run.call_args[0][0],
                         ["gcloud", "compute", "project-info", "describe", fmt, "--project", "p", "--quiet"])
        with mock.patch("subprocess.run", return_value=done) as run:
            Runner().run("gcp", ["compute", "project-info", "describe", "--project", "p"])
        self.assertEqual(run.call_args[0][0][-2:], ["--format=json", "--quiet"])

    def test_env_disables_prompts_and_installs(self):
        env = Runner().env()
        self.assertEqual(env["AWS_PAGER"], "")
        self.assertEqual(env["CLOUDSDK_CORE_DISABLE_PROMPTS"], "1")
        self.assertEqual(env["AZURE_EXTENSION_USE_DYNAMIC_INSTALL"], "no")
        self.assertEqual(env["AWS_RETRY_MODE"], "adaptive")

    def test_azure_rest_only_get_on_management(self):
        with self.assertRaises(NotAllowed):
            Runner().run("azure", ["rest", "--method", "post", "--url", "https://management.azure.com/x"])
        with self.assertRaises(NotAllowed):
            Runner().run("azure", ["rest", "--method", "get", "--url", "https://myvault.vault.azure.net/secrets"])

    def test_nonzero_exit_raises_classified_error(self):
        done = subprocess.CompletedProcess([], 254, stdout="", stderr="An error occurred (AccessDeniedException)")
        with mock.patch("subprocess.run", return_value=done):
            with self.assertRaises(CallError) as ctx:
                Runner().run("aws", ["kms", "list-keys"])
        self.assertEqual(ctx.exception.kind, "access_denied")

    def test_timeout_raises_timeout_kind(self):
        with mock.patch("subprocess.run", side_effect=subprocess.TimeoutExpired("aws", 1)):
            with self.assertRaises(CallError) as ctx:
                Runner(timeout=1).run("aws", ["kms", "list-keys"])
        self.assertEqual(ctx.exception.kind, "timeout")

    def test_connection_failures_are_unreachable_not_not_enabled(self):
        for text in ('Could not connect to the endpoint URL: "https://transfer.eu-west-9.amazonaws.com/"',
                     'Connect timeout on endpoint URL: "https://kms.us-east-1.amazonaws.com/"',
                     "SSL validation failed for https://kms.us-east-1.amazonaws.com/"):
            self.assertEqual(classify_error("aws", text), "unreachable", text)

    def test_classify_error(self):
        cases = [
            ("aws", "An error occurred (AccessDeniedException) when calling", "access_denied"),
            ("aws", "The SSO session associated with this profile has expired", "not_signed_in"),
            ("aws", "Unable to locate credentials. You can configure", "not_signed_in"),
            ("gcp", "ERROR: (gcloud.kms.locations.list) PERMISSION_DENIED: ...", "access_denied"),
            ("gcp", "Cloud KMS API has not been used in project 123 before or it is disabled", "not_enabled"),
            ("azure", "(AuthorizationFailed) The client does not have authorization", "access_denied"),
            ("azure", "Please run 'az login' to setup account.", "not_signed_in"),
            ("azure", "(MissingSubscriptionRegistration) The subscription is not registered", "not_enabled"),
            ("aws", "An error occurred (AccessDeniedException) when calling the ListKeys operation: User: "
                    "arn:aws:sts::111122223333:assumed-role/R/s is not authorized to perform: kms:ListKeys on "
                    "resource: * with an explicit deny in a service control policy", "blocked_by_policy"),
            ("aws", "An error occurred (AccessDenied) ... because no service control policy allows the "
                    "ec2:DescribeKeyPairs action", "blocked_by_policy"),
            ("aws", "An error occurred (AccessDeniedException) ... with an explicit deny in a resource control "
                    "policy", "blocked_by_policy"),
            ("aws", "An error occurred (AccessDeniedException) ... because no identity-based policy allows the "
                    "kms:ListKeys action", "access_denied"),
        ]
        for cloud, text, kind in cases:
            self.assertEqual(classify_error(cloud, text), kind, (cloud, text))


if __name__ == "__main__":
    unittest.main()
