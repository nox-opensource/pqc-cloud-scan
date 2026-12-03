# pqc-cloud-scan

A Claude Code skill that scans your AWS, Google Cloud and Azure environments, read-only, for pre-quantum cryptography and tells you how to fix each finding.

It finds where the cloud relies on RSA, elliptic-curve keys, or classical key exchange in TLS, IKE and SSH. For each finding it reports the fix, how hard it is, roughly how long it takes, and how likely the change is to cause an outage. Where no fix exists, it says so in bold: **No fix available yet** or **No fix without replacing it**.

## Why

NSA's CNSA 2.0 requires quantum-resistant algorithms in new national-security acquisitions from 1 January 2027, and a US executive order requires high-value and high-impact federal civilian systems to use post-quantum key exchange by the end of 2030. Traffic and data recorded today can be decrypted once a quantum computer exists (harvest now, decrypt later), so key exchange and data keys are the urgent part; signatures can only be forged later.

When we built this we found no open-source tool that inventories all three clouds and estimates the effort and outage risk of the fixes; several cover parts of it (listed in `skills/pqc-cloud-scan/references/coverage.md`). This one does the configuration side. The scanner is plain Python that collects data deterministically; Claude explains the results and looks for what the built-in checks missed.

## Install

**Claude Code plugin** (recommended: plugin skills keep the read-only guard hook even under strict enterprise settings):

```
/plugin marketplace add nox-opensource/pqc-cloud-scan
/plugin install pqc-cloud-scan@nox-opensource
```

**As a skill, with the skills CLI:**

```
npx skills add nox-opensource/pqc-cloud-scan
```

It asks which coding agent to install for, and whether to install for this project or for your user (`-g`). The command guard (layer 2 under "Read-only" below) is a Claude Code hook: in another agent the skill still runs, but only the scanner's own allowlist and the instructions keep it to reads, so a read-only identity matters even more there.

**Manually:** copy `skills/pqc-cloud-scan/` into `~/.claude/skills/` (or a project's `.claude/skills/`).

Requirements: macOS or Linux (v1.0 is untested on Windows), Python 3.9 or later (standard library only; nothing to `pip install`) and the CLIs of the clouds you want scanned, already signed in: `aws` (v2), `gcloud`, `az`.

## Usage

```
/pqc-cloud-scan                                  lists what you can reach and asks what to scan
/pqc-cloud-scan verbose                          full detail, per resource
/pqc-cloud-scan summary aws gcp                  everything you can reach on AWS and GCP
/pqc-cloud-scan verbose aws:prod gcp:acme-prod   one AWS profile, one GCP project
/pqc-cloud-scan azure                            every Azure subscription you can see
```

Installed as a plugin, the command is `/pqc-cloud-scan:pqc-cloud-scan` (same arguments). You can also just ask: "check our prod AWS account for quantum-vulnerable crypto".

Naming a cloud means all of it: `aws` scans every account your signed-in AWS CLI profiles reach (each account once), `gcp` every project and `azure` every subscription you can see. `aws:<profile>`, `gcp:<project>` and `azure:<subscription>` (all repeatable) narrow it to exactly those. You can also ask in plain words, for example "use the pqc-cloud-scan skill on my AWS and GCP and give me the summary", or "check only our prod AWS account".

If you name nothing, Claude lists what your credentials can reach and asks which to scan.

**Before scanning anything**, an access check runs for each selected scope:
- Are you signed in? If not, it shows the sign-in command and stops.
- Is every required read permission present? If not, it shows what is missing, the smallest role that grants it, and the grant commands for someone who manages access to run. It stops. You can tell Claude to continue without a permission; those checks are then reported as not checked.
- Can the identity write? If it clearly can, the scan recommends a read-only identity and continues only if you explicitly confirm. The scan itself stays read-only either way. This check is best-effort and recognizes broad admin access only:
  - AWS: the root user, or `AdministratorAccess`, `PowerUserAccess` or `IAMFullAccess` attached directly to the user or role.
  - GCP: an Owner or Editor role bound directly to the account on the project.
  - Azure: an Owner, Contributor or User Access Administrator role assignment.

  Anything else, such as write access through a group on AWS or GCP, an inline or custom policy, or a role inherited from a folder or organization, shows as "couldn't tell" and the scan continues. Don't read "couldn't tell" as "read-only".

With more than one account, project or subscription, Claude scans them one at a time and posts a one-line result after each, then the combined result at the end.

**Summary** (the default) gives one table across the clouds: first what is on the NSA's inventory list (see below), then findings by category and urgency, counts by fix status, total effort, outage-risk mix, the three actions to start with, and what wasn't checked. In this mode Claude is shown the totals, the names of the accounts, projects and subscriptions scanned, and the identity used. It is not shown resource names; those stay in the local result files.

**Verbose** adds every finding with each affected resource, its identifier, console link, the fix command with that resource filled in, difficulty, time, and outage risk with its reason.

## P-256 and Curve25519: the NSA's inventory list

In December 2026 the NSA published an advisory, "Immediate Actions to Push Toward Post-Quantum" (PP-26-4956). Its first action is an inventory: record which algorithms every system uses, "particularly checking for algorithms not approved in CNSA 2.0 or CNSA 1.0". The examples it names are DSA, elliptic curves other than P-384 or P-521, EdDSA, deprecated Diffie-Hellman groups and pairing-based cryptography. That covers the two curves most of the internet runs on: P-256 and Curve25519 (X25519 and Ed25519).

The scan puts those first. The summary's top row counts every key, certificate and VPN group it found on P-256, Curve25519, secp256k1 or a deprecated Diffie-Hellman group (IKE groups 22 to 24), and the verbose report marks each one **NSA: inventory now** with the curve.

What this does and doesn't mean:

- **It is an inventory the NSA asked for, not proof of a break.** The advisory does not say any algorithm is broken and gives one reason for the list: these algorithms are not approved in the NSA's CNSA suites. Its appendix reprints the 2016 suite (CNSA 1.0), which already required P-384, so P-256 and Curve25519 have been outside the approved list for years. Some cryptographers nevertheless read the timing as a sign that these curves are weaker than believed; no public evidence shows that. We flag them because the first step is the same either way: know where you use them.
- **It was written for US national security systems and the defense industrial base.** The advisory says it may be shared broadly, but it is guidance for those systems, not a rule for everyone else.
- **RSA and Diffie-Hellman below 3,072 bits are outside the same approved list** (a footnote says 2,048-bit may still be needed for legacy support). The scan reports RSA key sizes and VPN groups in its findings but counts only what the advisory names: the curves above and IKE groups 22 to 24.
- **Where the curve is read.** KMS and Key Vault keys, certificates whose key type the cloud reports, SSH and SFTP host keys, and VPN Diffie-Hellman groups. The different spellings (`ECC_NIST_P256`, `prime256v1`, `nistp256`, `EC-P-256`, `ECP256`, IKE group 19, `ed25519`) all map to the same curve.
- **Where it isn't.** TLS endpoints (load balancers, CDNs, API gateways) are read by policy name, not by curve. Almost every classical TLS policy negotiates Curve25519 or P-256, so treat everything in the "classical key exchange" row as on the list too. A few certificate checks don't read the key type at all; `references/coverage.md` says which.
- **Hybrid endpoints aren't flagged.** A hybrid key exchange such as X25519MLKEM768 still uses Curve25519, but the ML-KEM half protects the connection even if the curve fails.

The list lives in `skills/pqc-cloud-scan/rules/watchlist.json`, with a link to the advisory.

## What it reads, and never reads

**Reads:** configuration metadata through the cloud CLIs, using list, describe and get calls that are declared in the scanner's registry: key types and algorithms, certificate key algorithms, TLS policies, VPN tunnel settings, SSH public keys, certificate authorities. Public certificates and public keys only.

**Never reads:** secret values, parameter values, app settings, environment variables, startup scripts or user data, object or blob contents, access tokens. Collectors drop every metadata field they don't classify. Nothing is sent anywhere except to the cloud APIs through your own CLIs, and there is no telemetry.

Three reads return more than the scan needs, and the CLIs can't ask the server to leave it out: AWS `ec2 describe-vpn-connections` returns the tunnels' pre-shared keys, GCP `compute vpn-tunnels list` returns a hash of each tunnel's pre-shared key, and GCP instance and project metadata include startup scripts. For these the scanner asks the CLI for a projection (`--query` for the AWS CLI, `--format` for gcloud) that keeps only the fields it classifies. Those values therefore pass through the AWS CLI's or gcloud's own process memory, but are projected away inside that process: the scanner never sees them, and they are never kept or written.

## Read-only: four layers, and their limits

Only the first is a hard guarantee. The others catch mistakes, including Claude's.

1. **A read-only identity.** Run the scan with a read-only role: AWS `SecurityAudit` plus `ViewOnlyAccess` (or a minimal custom policy) with an explicit deny on data reads, GCP `roles/viewer` with `roles/iam.securityReviewer` and `roles/cloudkms.viewer`, Azure `Reader` (plus `Key Vault Reader` for certificates). This is the only layer the cloud enforces. `scan.py permissions --cloud <aws|gcp|azure>` prints exactly what the scan needs.
2. **A command guard.** The skill installs a `PreToolUse` hook (`scripts/guard.py`) that denies cloud-CLI commands that aren't reads (`aws`, `gcloud`, `az`, and `gsutil`, `bq`, `azcopy`, `eksctl`, `cdk`, `sam`), reads that return secrets or data (for example `get-secret-value`, `secrets versions access`, `az keyvault secret show`), chained or piped cloud commands, cloud commands run through `bash -c`, `xargs`, `awk`, `sed` and the like, writes through Terraform, Pulumi, kubectl and helm, `curl` or `wget` to cloud endpoints and instance metadata endpoints, any other program whose command line names a cloud CLI or SDK (`ssh host "aws ..."`, a container image of a CLI, a `boto3` one-liner), reads of the cloud CLIs' local credential files, and MCP tools that look like cloud writes. It matches commands by pattern, so a deliberately obfuscated command can still get past it; when it can't parse a cloud command it denies, and if the guard itself can't load or run, every call is blocked until `/clear`. It is active from the skill's first use until the session ends or `/clear`, so cloud writes stay blocked in that session after a scan.
3. **The scanner's runner.** Every call goes through one function that checks it against the declared operations before running it, as an argument list, never through a shell. Anything else raises.
4. **The instructions.** `SKILL.md` starts with the read-only rules: no writes, no secrets, fixes are printed for a person to run, never applied.

Honest limits: layers 2 to 4 are guardrails, not a sandbox. If you run the scanner with a credential that can write, only your own care and layers 3 and 4 stand between a bug and a change. Use a read-only identity.

## Outputs

Files go to `./pqc-scan-results/<YYYY-MM-DDTHHMMSS>/` (or `--out`). A folder the scan creates is readable only by you (mode 700) and holds a `.gitignore` containing `*`, so the results aren't committed by accident.

| File | Contents |
|---|---|
| `summary.md` | The summary (always) |
| `report.md` | Per-resource report (verbose only) |
| `findings.json` | Findings with fix status, steps, difficulty, time, outage risk |
| `inventory.json` | Every asset the scan read, with its crypto attributes |
| `coverage.json` | What was checked, and what wasn't with the permission needed |
| `preflight.json` | The access check |
| `run.json` | Tool and rules version, scope, timings (the only file with timestamps) |

Results are deterministic: an unchanged environment gives the same findings in the same order. The folder can contain resource names and identifiers; treat it as sensitive.

## Running without Claude

```
python3 skills/pqc-cloud-scan/scripts/scan.py list
python3 skills/pqc-cloud-scan/scripts/scan.py permissions --cloud aws
python3 skills/pqc-cloud-scan/scripts/scan.py preflight --clouds aws --aws-profile prod
python3 skills/pqc-cloud-scan/scripts/scan.py scan --mode verbose --clouds aws,gcp --aws-profile prod --gcp-project acme-prod
```

`scan.py plan <scope flags>` prints one `scan` command per account, project or subscription plus a `combine` command, which is how the skill reports progress; `scan.py combine <run folder>` merges their results into one summary. A single `scan` over many scopes prints a progress line as each one finishes collecting.

Flags: `--clouds`, `--aws-profile` (repeatable), `--aws-all-profiles`, `--aws-region` (repeatable), `--gcp-project` (repeatable), `--gcp-all-projects`, `--gcp-impersonate`, `--gcp-access-token-file`, `--azure-subscription` (repeatable), `--azure-all-subscriptions`, `--out`, `--max-workers`, `--allow-write-identity`, `--continue-without-permissions`.

With no `--clouds` and no scope flags it scans the current context of every installed CLI: AWS with `AWS_PROFILE` or, if that is unset, whatever the AWS CLI's own credential chain finds (environment variables, the default profile, an instance or container role); the active gcloud project; the active Azure subscription. A cloud whose CLI isn't installed or isn't signed in is skipped and named in the access check; the run stops only if no cloud is left. A cloud you name explicitly must be ready, or the run stops.

`--max-workers N` (default 8) sets how many collector calls run at once (one per collector, scope and region). Lower it if a cloud API throttles you; raise it to speed up large scans, such as many GCP projects or every AWS region. Within one GCP project a collector makes at most 4 calls at a time.

Exit codes: 0 ok, 2 usage, 3 missing read access, 4 identity can write, 5 not signed in. That makes it usable in CI.

## What v1.0 covers

AWS: KMS, ACM, IAM server certificates, ALB/NLB, Classic Load Balancers, CloudFront, API Gateway, Transfer Family, Site-to-Site VPN, EC2 key pairs, RDS/Aurora CAs. GCP: Cloud KMS, load balancer SSL policies and proxies, SSL certificates, Certificate Manager, Cloud VPN, service-account keys, SSH keys in metadata, Cloud SQL CAs. Azure: Key Vault keys and certificates, Front Door, Application Gateway, App Service, VPN Gateway, VM SSH keys, customer-managed keys for Storage and disks.

It reads cloud configuration only. It does not see inside workloads (application TLS, SSH servers), source code, container images or live handshakes. Government and sovereign clouds are not covered yet. See `skills/pqc-cloud-scan/references/coverage.md` for the full list and what comes next.

## How well tested

v1.0 is new. Here is what has and hasn't run against real resources.

- **Google Cloud:** scanned across 19 real projects. Load balancer policies, SSL certificates, Certificate Manager, Cloud SQL, Cloud KMS and SSH-key checks have seen real resources. The Cloud VPN and service-account key checks have not: those projects had none.
- **AWS:** every check ran without errors in all 17 enabled regions of a real account, but that account held almost nothing. Only the KMS check has seen a real resource. The other AWS checks are tested against response shapes taken from AWS documentation.
- **Azure:** every check ran without errors on a real but empty subscription. All Azure checks are tested against documented response shapes only.
- **Read-only behaviour:** after a scan of the AWS account, CloudTrail showed no write calls from the scanning identity. The guard and both install methods (plugin and plain skill) were exercised in real Claude Code sessions. That includes a project install made with `npx skills add`; its user-wide install (`-g`) was checked only by running the guard against the folders it uses, and no agent other than Claude Code has been tried.

So a parsing bug on real AWS or Azure resources is possible. If a check reports nothing where you know resources exist, please open an issue; `coverage.json` shows which checks ran.

## Contributing a collector

Collectors are small functions registered in `skills/pqc-cloud-scan/scripts/pqcscan/registry.py`, one per cloud surface, in `pqcscan/clouds/`.

1. Add a function decorated with `@registry.collector(...)` that declares its cloud, name, service, whether it is regional, the exact CLI operations it calls, the permissions they need, and a cheap probe command for the access check. It returns normalized assets with their crypto attributes. Declared operations are the only calls the runner allows.
2. Keep it read-only and metadata-only: no call that returns a secret, data or a token, and drop every field you don't classify.
3. Add classification and finding rules in `rules/<cloud>.json`. Any `hybrid` or `safe` classification, and any fix status other than `unconfirmed`, needs official `sources`; without them the code downgrades it.
4. Add tests with fixtures in `tests/`, and run them from the repo root: `python3 -m unittest discover -s tests -t .`.
5. Python 3.9 syntax, standard library only.

Found a service the scanner misses? Open a "Suggest a new check" issue: the service, why it matters, the API and fields, and a redacted sample. After a verbose scan, the skill drafts these for you. More in `CONTRIBUTING.md`.

## Security

Found a way to make the skill write to a cloud, read a secret, or get past the guard? Please report it privately: see `SECURITY.md`.

## Disclaimer

Difficulty, time and outage-risk estimates are guidance for planning, not commitments, and they can't know your clients, partners or change rules. "Not checked" means not checked, not fine. A result of no findings is not a statement that an environment is quantum-safe. This is not legal, compliance or investment advice.

## License

Apache-2.0. See `LICENSE`.
