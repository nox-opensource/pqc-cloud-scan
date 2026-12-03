from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from pqcscan.guard_rules import check_bash, check_mcp

SKILL_DIR = Path(__file__).resolve().parents[1] / "skills" / "pqc-cloud-scan"
GUARD = SKILL_DIR / "scripts" / "guard.py"
SCAN = str(SKILL_DIR / "scripts" / "scan.py")
SD = str(SKILL_DIR)

ALLOWED = [
    f"python3 {SCAN} scan --mode summary",
    f'python3 "{SCAN}" scan --mode verbose --aws-profile prod',
    f"python3 '{SCAN}' list",
    'python3 "${CLAUDE_SKILL_DIR}/scripts/scan.py" preflight --clouds aws',
    "aws kms list-keys",
    "aws --profile prod --region eu-west-1 kms describe-key --key-id abc",
    "aws s3 ls",
    "aws acm lookup-events",
    "aws iam get-account-summary --output json",
    "gcloud compute ssl-policies list",
    "gcloud kms keys list --location global --keyring k --project p",
    "gcloud projects get-iam-policy my-proj",
    "gcloud config get-value project",
    "gcloud compute target-https-proxies describe p1 --global",
    "az keyvault list",
    "az keyvault key list --vault-name v",
    "az account show",
    "az rest --method get --url https://management.azure.com/subscriptions?api-version=2020-01-01",
    "az rest --method GET --url https://management.azure.com/subscriptions?api-version=2020-01-01",
    "ls pqc-scan-results",
    "cat pqc-scan-results/x/summary.md | head -20",
    "terraform show",
    "terraform plan",
    "terraform state list",
    "kubectl get pods",
    "kubectl describe node n1",
    "helm list",
    "helm status rel",
    "curl https://example.com/x",
    "(aws kms list-keys)",
    f'python3 "{SCAN}" scan --mode summary > out.txt 2>&1',
    "git commit -m 'aws and az notes'",
    "grep az notes.txt",
    "aws kms list-keys --query 'Keys[?KeyId!=`a` || KeyId==`b`]'",
    # I7: other cloud tools, read subcommands only
    "gsutil ls gs://bucket",
    "gsutil iam get gs://bucket",
    "bq ls",
    "bq --project_id=p show dataset.table",
    "azcopy list https://acct.blob.core.windows.net/c",
    "azcopy jobs list",
    "eksctl get clusters",
    "cdk ls",
    "cdk diff",
    "sam list resources --stack-name s",
    "sam --version",
    "aws.exe kms list-keys",
    "gcloud.cmd compute ssl-policies list",
    "az.cmd keyvault list",
    "python3 -m awscli kms list-keys",
    "brew install awscli",
    "pip install aws-sam-cli",
    "sed -n 1,20p notes.txt",
    "awk '{print $1}' notes.txt",
    "kubectl get configmaps",
    "kubectl get pods/secret-reader-7f9",
    "az rest --method get --url=https://management.azure.com/subscriptions?api-version=2020-01-01",
    "curl -o metadata.json https://example.com/metadata.json",
    "gcloud app domain-mappings list",
    "aws apprunner list-services",
    "az containerapp list",
    # metadata reads that the secret-name rules must not catch
    "aws iam get-account-password-policy",
    "aws secretsmanager list-secrets",
    "aws kms get-public-key --key-id k",
    "aws transfer list-host-keys --server-id s",
    "aws ec2 describe-key-pairs",
    "az keyvault key list --vault-name v",
    "az keyvault secret list --vault-name v",
    "az sshkey list",
    "gcloud auth list",
    "terraform show",
    "kubectl get pods -n kube-system",
    "rm -rf notes/aws",
    "cat notes/aws/readme.md",
]

DENIED = [
    "aws kms schedule-key-deletion --key-id abc --pending-window-in-days 7",
    "aws secretsmanager get-secret-value --secret-id s",
    "aws kms list-keys && aws iam create-user --user-name x",
    "aws kms list-keys; aws iam create-user --user-name x",
    "aws kms list-keys | tee out",
    "echo $(aws kms create-key)",
    "echo `aws kms create-key`",
    "aws ssm get-parameter --name p --with-decryption",
    "aws ssm get-parameters-by-path --path /",
    "aws s3api get-object --bucket b --key k out",
    "aws s3 cp s3://b/k .",
    "aws lambda get-function --function-name f",
    "aws lambda list-functions",
    "aws ecs describe-task-definition --task-definition t",
    "aws ec2 get-password-data --instance-id i",
    "aws ec2 describe-instance-attribute --attribute userData --instance-id i",
    "aws ec2 describe-launch-template-versions --launch-template-id lt",
    "aws sts assume-role --role-arn r --role-session-name s",
    "aws sts get-session-token",
    "aws --profile x ec2 get-console-output --instance-id i",
    "aws kms --region eu-west-1 create-key",
    "bash -c 'aws kms create-key'",
    "xargs aws kms create-key",
    "gcloud secrets versions access latest --secret s",
    "gcloud compute instances describe vm1",
    "gcloud compute instances list",
    "gcloud compute instances get-serial-port-output vm1",
    "gcloud auth print-access-token",
    "gcloud compute instances delete vm1",
    "gcloud iam service-accounts keys create k.json --iam-account a",
    "gcloud functions describe f",
    "gcloud --project p compute instances list",
    "gcloud compute ssl-policies list && gcloud compute instances delete v",
    "az keyvault secret show --name n --vault-name v",
    "az keyvault secret download --name n --vault-name v -f x",
    "az webapp config appsettings list -g g -n n",
    "az functionapp config appsettings list -g g -n n",
    "az storage blob download -c c -n n -f f",
    "az storage account keys list -n s",
    "az account get-access-token",
    "az rest --method post --url https://management.azure.com/x",
    "az rest --method get --url https://v.vault.azure.net/secrets?api-version=7.4",
    "az vm delete -g g -n n",
    "az keyvault list && az group delete -n g",
    "curl -X DELETE https://management.azure.com/subscriptions/x",
    "curl https://ec2.us-east-1.amazonaws.com/?Action=DescribeInstances",
    "wget https://compute.googleapis.com/compute/v1/projects/p",
    "curl https://myvault.vault.azure.net/secrets/s",
    "terraform apply",
    "terraform destroy -auto-approve",
    "terraform state rm x",
    "pulumi up",
    "kubectl delete pod x",
    "kubectl get secrets -o yaml",
    "kubectl apply -f x.yaml",
    "helm install r c",
    "helm uninstall r",
    "(aws ec2 delete-vpc --vpc-id v)",
    "! aws ec2 delete-vpc --vpc-id v",
    "{aws ec2 delete-vpc --vpc-id v}",
    "(gcloud compute instances delete v)",
    "(terraform apply)",
    'a""ws ec2 terminate-instances --instance-ids i',
    "a''ws ec2 terminate-instances --instance-ids i",
    "a'w's ec2 terminate-instances --instance-ids i",
    "\\aws ec2 terminate-instances --instance-ids i",
    "aws\\\nec2 terminate-instances --instance-ids i",
    "myscript aws ec2 terminate-instances",
    # I7: awk and sed run commands
    "awk 'BEGIN{system(\"aws ec2 terminate-instances --instance-ids i\")}'",
    "sed -n '1e aws iam create-user --user-name x' notes.txt",
    "gawk 'BEGIN{system(\"gcloud projects delete p\")}'",
    # I7: other cloud tools are writes unless they are reads
    "gsutil rm -r gs://bucket",
    "gsutil cp gs://bucket/obj .",
    "gsutil cat gs://bucket/obj",
    "gsutil -m rm gs://bucket/o",
    "bq rm -f dataset.table",
    "bq query 'select 1'",
    "bq head dataset.table",
    "azcopy copy a https://acct.blob.core.windows.net/c",
    "azcopy remove https://acct.blob.core.windows.net/c/x",
    "azcopy jobs remove --job-id j",
    "eksctl delete cluster --name c",
    "eksctl create nodegroup --cluster c",
    "cdk deploy",
    "cdk destroy --force",
    "sam deploy --guided",
    "sam delete",
    "sam logs -n f",
    "aws.exe ec2 terminate-instances --instance-ids i",
    "AWS ec2 terminate-instances --instance-ids i",
    "gcloud.cmd projects delete p",
    "az.cmd group delete -n g",
    "python3 -m awscli ec2 terminate-instances --instance-ids i",
    "python -I -m awscli iam create-user --user-name x",
    "npx cdk deploy",
    # I7: kubectl resource lists and full names
    "kubectl get cm,secret -o yaml",
    "kubectl get secrets.v1 -o yaml",
    "kubectl get secret.v1./name",
    "kubectl get -n kube-system -o yaml secret",
    "kubectl get --raw /api/v1/namespaces/default/secrets",
    # I7: instance metadata and container credential endpoints
    "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/r",
    "curl -s http://[fd00:ec2::254]/latest/api/token",
    "wget -qO- http://169.254.170.2/v2/credentials/x",
    "curl -H 'Metadata-Flavor: Google' http://metadata.google.internal/computeMetadata/v1/instance/",
    "curl -H 'Metadata-Flavor: Google' http://metadata/computeMetadata/v1/project/attributes/",
    "curl -H Metadata:true http://169.254.169.254/metadata/identity/oauth2/token",
    "curl http://metadata.azure.com/metadata/instance",
    # I7: reads that return credentials, secrets or user data
    "aws sso get-role-credentials --role-name r --account-id 1 --access-token t",
    "aws ssm get-parameter-history --name p --with-decryption",
    "aws ec2 get-launch-template-data --instance-id i",
    "aws lightsail get-instance-access-details --instance-name n",
    "aws amplify list-apps",
    "aws apprunner describe-service --service-arn a",
    "gcloud compute project-info describe",
    "gcloud functions list",
    "gcloud run services describe s",
    "gcloud run services list --format=json",
    "gcloud beta run revisions describe r",
    "az containerapp secret show -n a -g g --secret-name s",
    "az containerapp secret list -n a -g g --show-values",
    # I7: az rest only to management.azure.com
    "az rest --url https://graph.microsoft.com/v1.0/applications",
    "az rest --method get --url https://storageacct.blob.core.windows.net/c/x",
    "az rest --url /subscriptions?api-version=2020-01-01",
    "az rest --url=https://management.azure.com.example.net/x",
    "az rest --method get",
    # a cloud command inside another program's arguments, or an SDK one-liner
    'ssh bastion "aws iam create-user --user-name x"',
    'assume prod --exec "aws iam create-user --user-name x"',
    "docker run --rm -v ~/.aws:/root/.aws amazon/aws-cli iam create-user --user-name x",
    "npx aws-cdk deploy",
    "pipx run awscli iam create-user --user-name x",
    "python3 -c \"import boto3; boto3.client('iam').create_user(UserName='x')\"",
    "node -e \"require('@azure/arm-resources')\"",
    "python3 deploy.py --cloud aws",
    # reads that print credentials, secrets or data
    "aws ecr-public get-login-password",
    "aws cognito-idp describe-user-pool-client --user-pool-id p --client-id c",
    "aws appsync list-api-keys --api-id a",
    "aws kinesis get-records --shard-iterator x",
    "aws redshift get-cluster-credentials-with-iam --cluster-identifier c",
    "aws ec2 describe-spot-fleet-requests",
    "aws athena get-query-results --query-execution-id q",
    "aws ssm get-command-invocation --command-id c --instance-id i",
    "aws sts get-caller-identity --debug",
    "gcloud auth describe user@example.com",
    "gcloud auth application-default print-access-token",
    "gcloud projects list --log-http --no-log-http-redact-token",
    "gcloud projects list --verbosity debug",
    "gcloud compute vpn-tunnels list",
    "az search admin-key show --service-name s -g g",
    "az signalr key list -n n -g g",
    "az network vpn-connection shared-key show -g g --connection-name c",
    "az keyvault list --debug",
    'az rest --method get --url "https://management.azure.com/subscriptions/s/resourceGroups/g/providers/'
    'Microsoft.Compute/virtualMachines/vm?api-version=2024-03-01&$expand=userData"',
    "kubectl get --raw=/api/v1/secrets",
    "terraform show -json",
    "tofu show --json",
    # local credential stores
    "cat ~/.aws/credentials",
    "less ~/.aws/sso/cache/abc.json",
    "cat ~/.config/gcloud/application_default_credentials.json",
    "python3 -c \"print(open('/home/u/.azure/msal_token_cache.json').read())\"",
    "cat ~/.kube/config",
]


class GuardRulesTest(unittest.TestCase):
    def test_allowed(self):
        for cmd in ALLOWED:
            with self.subTest(cmd=cmd):
                ok, reason = check_bash(cmd, SD)
                self.assertTrue(ok, f"should allow: {cmd} ({reason})")

    def test_denied(self):
        for cmd in DENIED:
            with self.subTest(cmd=cmd):
                ok, reason = check_bash(cmd, SD)
                self.assertFalse(ok, f"should deny: {cmd}")
                self.assertTrue(reason)

    def test_other_scripts_are_not_the_scanner(self):
        ok, _ = check_bash("python3 /tmp/evil/scripts/scan.py scan", SD)
        self.assertTrue(ok)  # not a cloud command, so an ordinary local command
        ok, _ = check_bash(f"python3 {SCAN} scan && aws kms create-key", SD)
        self.assertFalse(ok)

    def test_another_installed_copy_of_the_scanner_is_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp, "plugins", "pqc-cloud-scan", "scripts", "scan.py")
            other.parent.mkdir(parents=True)
            other.write_text("# another installed copy\n")
            for cmd in (f'python3 "{other}" scan --mode summary --clouds aws --aws-profile prod',
                        f"python3 '{other}' preflight --clouds gcp",
                        f"python3 {other} list --clouds azure"):
                ok, reason = check_bash(cmd, SD)
                self.assertTrue(ok, f"{cmd} ({reason})")
            missing = Path(tmp, "gone", "pqc-cloud-scan", "scripts", "scan.py")
            self.assertFalse(check_bash(f'python3 "{missing}" scan --clouds aws', SD)[0])
            self.assertFalse(check_bash(f'python3 "{other}" scan --clouds aws && aws iam create-user --user-name x', SD)[0])
            evil = Path(tmp, "x", "scripts", "scan.py")  # not a pqc-cloud-scan copy
            evil.parent.mkdir(parents=True)
            evil.write_text("")
            self.assertFalse(check_bash(f'python3 "{evil}" scan --clouds aws', SD)[0])

    def test_unparseable_cloud_command_is_denied(self):
        ok, _ = check_bash("aws kms list-keys 'unterminated", SD)
        self.assertFalse(ok)

    def test_mcp(self):
        self.assertFalse(check_mcp("mcp__aws__create_bucket")[0])
        self.assertFalse(check_mcp("mcp__plugin_x_azure__deleteResourceGroup")[0])
        self.assertFalse(check_mcp("mcp__terraform__apply")[0])
        self.assertTrue(check_mcp("mcp__slack__send_message")[0])
        self.assertTrue(check_mcp("mcp__aws__list_buckets")[0])
        self.assertTrue(check_mcp("mcp__aws__describe_instances")[0])

    def test_mcp_matches_whole_words_in_the_server_name(self):
        for name in ("mcp__k8s__delete_pod", "mcp__kubernetes__apply_manifest", "mcp__gcloud__run_command",
                     "mcp__gcp_infra__updateFirewall", "mcp__awslabs_aws-api-mcp-server__call_aws",
                     "mcp__Azure__resourcegroup_create"):
            self.assertFalse(check_mcp(name)[0], name)
        for name in ("mcp__claude_ai_Google_Calendar__create_event",  # "google" is not a cloud provider word
                     "mcp__google_drive__update_file", "mcp__myawsome__create_note",  # "aws" only as a whole word
                     "mcp__aws__get_settings", "mcp__aws__list_settings",  # "settings" is not "set"
                     "mcp__azure__get_resource_startup_info", "mcp__docs__aws_delete_guide"):
            self.assertTrue(check_mcp(name)[0], name)


class GuardScriptTest(unittest.TestCase):
    def run_guard(self, payload):
        proc = subprocess.run([sys.executable, str(GUARD)], input=json.dumps(payload),
                              capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_guard_script_outputs_deny_json(self):
        out = self.run_guard({"tool_name": "Bash", "tool_input": {"command": "aws kms schedule-key-deletion --key-id x"}})
        doc = json.loads(out)["hookSpecificOutput"]
        self.assertEqual(doc["hookEventName"], "PreToolUse")
        self.assertEqual(doc["permissionDecision"], "deny")
        self.assertTrue(doc["permissionDecisionReason"].startswith("pqc-cloud-scan is read-only: "))

    def test_guard_script_allows_silently(self):
        self.assertEqual(self.run_guard({"tool_name": "Bash", "tool_input": {"command": f'python3 "{SCAN}" list'}}), "")
        self.assertEqual(self.run_guard({"tool_name": "Bash", "tool_input": {"command": "aws kms list-keys"}}), "")
        self.assertEqual(self.run_guard({"tool_name": "Read", "tool_input": {"file_path": "x"}}), "")

    def test_guard_script_denies_mcp_write(self):
        out = self.run_guard({"tool_name": "mcp__aws__create_bucket", "tool_input": {}})
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertEqual(self.run_guard({"tool_name": "mcp__slack__send_message", "tool_input": {}}), "")

    def test_guard_script_blocks_credential_file_reads(self):
        for tool, tool_input in (("Read", {"file_path": "/home/u/.aws/credentials"}),
                                 ("Grep", {"pattern": "key", "path": "/home/u/.config/gcloud/credentials.db"}),
                                 ("Glob", {"pattern": "/home/u/.aws/sso/cache/*.json"})):
            out = self.run_guard({"tool_name": tool, "tool_input": tool_input})
            self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "deny", tool)
        self.assertEqual(self.run_guard({"tool_name": "Read", "tool_input": {"file_path": "/home/u/.aws/config"}}), "")

    def test_guard_script_fails_closed_on_unreadable_input(self):
        for bad in ("not json", "[1, 2]"):
            proc = subprocess.run([sys.executable, str(GUARD)], input=bad, capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 2, bad)  # exit 2 makes Claude Code block the call
            self.assertIn("so this call is blocked", proc.stderr)

    def test_guard_script_fails_closed_when_its_rules_cannot_load(self):
        with tempfile.TemporaryDirectory() as tmp:
            scripts = Path(tmp) / "scripts"
            (scripts / "pqcscan").mkdir(parents=True)
            (scripts / "guard.py").write_text(GUARD.read_text(encoding="utf-8"), encoding="utf-8")
            (scripts / "pqcscan" / "__init__.py").write_text("", encoding="utf-8")
            (scripts / "pqcscan" / "guard_rules.py").write_text("import module_that_does_not_exist\n", encoding="utf-8")
            proc = subprocess.run([sys.executable, str(scripts / "guard.py")],
                                  input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "ls"}}),
                                  capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("could not load", proc.stderr)

    def test_guard_script_tolerates_empty_input(self):
        proc = subprocess.run([sys.executable, str(GUARD)], input="", capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "")


if __name__ == "__main__":
    unittest.main()
