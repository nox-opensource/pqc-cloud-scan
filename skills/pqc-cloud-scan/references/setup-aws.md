# Set up read-only AWS access

The scan makes only `describe`, `list` and `get` calls. It never reads secret values, key material, pre-shared keys or object contents. Each CLI profile is one account: the scan covers the profiles you name with `--aws-profile`, or every signed-in profile with `--aws-all-profiles` (each account once), in every enabled region (or the ones you pass with `--aws-region`).

## 1. Sign in

Use a profile that already works with the AWS CLI:

```
aws sso login --profile <profile>
aws sts get-caller-identity --profile <profile>
```

Then scan with `--aws-profile <profile>`. Without that flag the scan uses `AWS_PROFILE` if it is set; otherwise it passes no `--profile` and the AWS CLI's own credential chain decides (environment credentials, web identity, container or instance roles, `AWS_DEFAULT_PROFILE`, the default profile).

## 2. Create a read-only identity

Use the two AWS managed policies. Together they cover every call the scan makes.

| Policy | ARN |
|---|---|
| SecurityAudit | `arn:aws:iam::aws:policy/SecurityAudit` |
| ViewOnlyAccess | `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess` |

For an IAM user:

```
aws iam attach-user-policy --user-name <user> --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam attach-user-policy --user-name <user> --policy-arn arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
```

For an IAM role:

```
aws iam attach-role-policy --role-name <role> --policy-arn arn:aws:iam::aws:policy/SecurityAudit
aws iam attach-role-policy --role-name <role> --policy-arn arn:aws:iam::aws:policy/job-function/ViewOnlyAccess
```

For IAM Identity Center (SSO): add both policies to a permission set and assign it to the user. Console path: IAM Identity Center > Permission sets > Create permission set > Custom permission set > AWS managed policies > select SecurityAudit and ViewOnlyAccess. Then assign it to the user for the account.

Console path for users and roles: IAM > Users (or Roles) > the identity > Add permissions > Attach policies > SecurityAudit, ViewOnlyAccess.

### Deny data reads explicitly

`SecurityAudit` and `ViewOnlyAccess` are read-only, but read-only still includes some reads of data and secrets. Add an explicit `Deny` so the identity can't read secret values, parameters, object contents or decrypted data even if another policy allows it. An explicit deny always wins in IAM. The scan uses none of these actions. Save this as `deny-data-reads.json`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DenyDataPlaneReads",
      "Effect": "Deny",
      "Action": [
        "secretsmanager:GetSecretValue",
        "secretsmanager:BatchGetSecretValue",
        "ssm:GetParameter",
        "ssm:GetParameters",
        "ssm:GetParametersByPath",
        "ssm:GetParameterHistory",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "kms:Decrypt",
        "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext",
        "dynamodb:GetItem",
        "dynamodb:BatchGetItem",
        "dynamodb:Query",
        "dynamodb:Scan",
        "lambda:GetFunction",
        "lambda:GetFunctionConfiguration",
        "ec2:GetPasswordData",
        "ec2:GetConsoleOutput",
        "ec2:GetConsoleScreenshot",
        "ec2:GetLaunchTemplateData",
        "ec2:DescribeInstanceAttribute",
        "logs:GetLogEvents",
        "logs:FilterLogEvents",
        "lightsail:GetInstanceAccessDetails"
      ],
      "Resource": "*"
    }
  ]
}
```

Attach it as an inline policy (needs IAM admin):

```
aws iam put-user-policy --user-name <user> --policy-name pqc-scan-deny-data-reads --policy-document file://deny-data-reads.json
aws iam put-role-policy --role-name <role> --policy-name pqc-scan-deny-data-reads --policy-document file://deny-data-reads.json
```

For IAM Identity Center, paste the same JSON as the permission set's inline policy (Permission sets > the set > Inline policy).

The scan warns if the identity has `AdministratorAccess`, `PowerUserAccess` or `IAMFullAccess` attached. The scan itself stays read-only, but a read-only identity is safer. Pass `--allow-write-identity` to continue anyway.

## Other ways to sign in

The scan runs the AWS CLI, so anything the CLI can authenticate with works. Never paste keys or tokens into the chat. Configure the profile or export the variables yourself, then run the scan with that profile. Account IDs below are placeholders.

**Two-hop role chain** (`~/.aws/config`): base profile, then role A, then role B with an external ID.

```
[profile base]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = Engineer

[profile role-a]
role_arn = arn:aws:iam::111122223333:role/RoleA
source_profile = base

[profile role-b]
role_arn = arn:aws:iam::444455556666:role/RoleB
source_profile = role-a
external_id = example-external-id
```

Run: `scan.py scan --aws-profile role-b`. Add `mfa_serial = arn:aws:iam::111122223333:mfa/<user>` to a profile if the role requires MFA.

**Web identity federation, then a further role hop:**

```
[profile federated]
role_arn = arn:aws:iam::111122223333:role/WebIdentityRole
web_identity_token_file = /path/to/token

[profile scan-role]
role_arn = arn:aws:iam::444455556666:role/ScanRole
source_profile = federated
```

**SSO:**

```
[sso-session corp]
sso_start_url = https://example.awsapps.com/start
sso_region = us-east-1
sso_registration_scopes = sso:account:access

[profile sso-scan]
sso_session = corp
sso_account_id = 111122223333
sso_role_name = SecurityAudit
```

Sign in with `aws sso login --profile sso-scan`.

**Environment session credentials** (for example from CI, a container task role or an assumed role you exported yourself): export `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` (or `AWS_WEB_IDENTITY_TOKEN_FILE` with `AWS_ROLE_ARN`, or the container credential variables) in your own terminal, leave `AWS_PROFILE` unset, and run the scan without `--aws-profile`. The scan then adds no `--profile` and uses the CLI's normal credential chain, which also covers an EC2 instance role, `AWS_DEFAULT_PROFILE` and the `default` profile. If `AWS_PROFILE` is set it wins.

## 3. Minimal permissions

If you prefer a custom policy, these are the only actions the scan uses. The list matches `python3 scripts/scan.py permissions --cloud aws`.

Access check:
- `ec2:DescribeRegions`
- `iam:ListAttachedRolePolicies`
- `iam:ListAttachedUserPolicies`

Collectors:
- `aws.acm`: `acm:ListCertificates`, `acm:DescribeCertificate`
- `aws.apigateway`: `apigateway:GET`
- `aws.cloudfront`: `cloudfront:ListDistributions`
- `aws.ec2_keypairs`: `ec2:DescribeKeyPairs`
- `aws.elb_classic`: `elasticloadbalancing:DescribeLoadBalancers`
- `aws.elbv2`: `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners`
- `aws.iam_server_certs`: `iam:ListServerCertificates`
- `aws.kms`: `kms:ListKeys`, `kms:DescribeKey`, `kms:ListAliases`
- `aws.rds`: `rds:DescribeDBInstances`
- `aws.transfer`: `transfer:ListServers`, `transfer:DescribeServer`, `transfer:ListHostKeys`
- `aws.vpn`: `ec2:DescribeVpnConnections`

`sts:GetCallerIdentity` needs no permission.

## 4. Things to know

- **KMS keys you cannot read.** A key policy can deny `kms:DescribeKey` even to administrators. Those keys are counted in the coverage table as partial; they are never reported as safe.
- **Opt-in regions.** Only regions that are enabled for the account are scanned.
- **ACM.** The scan asks for every key type. Without that, `list-certificates` returns only RSA 2048 certificates.
- **Not visible through AWS APIs:** TLS inside your workloads, SSH servers on instances, and CloudHSM keys.
