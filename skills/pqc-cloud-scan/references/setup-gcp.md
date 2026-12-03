# Google Cloud setup: a read-only identity for pqc-cloud-scan

The scan only runs `gcloud` list and describe calls. It never writes, never enables an API,
never reads secret values and never calls `gcloud auth print-access-token`.

## 1. Create a read-only identity

Use a dedicated service account in one of your projects (recommended), or a user with the same roles.
Replace `PROJECT_ID` with the project that should own the account.

```
gcloud iam service-accounts create pqc-scanner --project PROJECT_ID --display-name "pqc-cloud-scan (read-only)"
```

Prefer impersonation over a downloaded key (keys are themselves quantum-vulnerable findings):

```
gcloud auth login
gcloud config set auth/impersonate_service_account pqc-scanner@PROJECT_ID.iam.gserviceaccount.com
```

(Impersonating needs `roles/iam.serviceAccountTokenCreator` on the service account for your user.) Instead of the property you can pass `--gcp-impersonate pqc-scanner@PROJECT_ID.iam.gserviceaccount.com` to the scan; a comma-separated list is a delegation chain. Either way, the access check reports and checks the last service account in the chain, because that is the identity whose roles apply.

## 2. Managed roles

| Role | Why |
|---|---|
| `roles/viewer` | list Compute, Cloud SQL, Certificate Manager, IAM service accounts and their keys, and project metadata |
| `roles/iam.securityReviewer` | list IAM policies and read security-relevant configuration |
| `roles/cloudkms.viewer` | list key rings, keys and key versions (not included in `roles/viewer`) |

## 3. Grant commands

For each project to scan (or once on the folder or organization with `gcloud resource-manager folders ...` / `gcloud organizations add-iam-policy-binding`):

```
MEMBER=serviceAccount:pqc-scanner@PROJECT_ID.iam.gserviceaccount.com   # or user:you@example.com
gcloud projects add-iam-policy-binding TARGET_PROJECT --member=$MEMBER --role=roles/viewer
gcloud projects add-iam-policy-binding TARGET_PROJECT --member=$MEMBER --role=roles/iam.securityReviewer
gcloud projects add-iam-policy-binding TARGET_PROJECT --member=$MEMBER --role=roles/cloudkms.viewer
```

An API that is not enabled in a project is reported as "not applicable"; the scan never enables it.

## 4. Minimal permissions

These match `python3 scripts/scan.py permissions --cloud gcp`:

- `resourcemanager.projects.get`
- `resourcemanager.projects.getIamPolicy`
- `cloudkms.locations.list`
- `cloudkms.keyRings.list`
- `cloudkms.cryptoKeys.list`
- `cloudkms.cryptoKeyVersions.list`
- `compute.sslPolicies.list`
- `compute.targetHttpsProxies.list`
- `compute.targetSslProxies.list`
- `compute.sslCertificates.list`
- `certificatemanager.certs.list`
- `compute.vpnTunnels.list`
- `iam.serviceAccounts.list`
- `iam.serviceAccountKeys.list`
- `compute.projects.get`
- `compute.instances.list`
- `cloudsql.instances.list`

## 5. Notes

- `--gcp-all-projects` scans every ACTIVE project returned by `gcloud projects list`.
- Instance and project metadata are read only to extract SSH key types and comments. gcloud is asked for a `--format` projection with `filter("key=(ssh-keys enable-oslogin)")`, so only those two items are printed: startup scripts and every other metadata item pass through gcloud's own process memory but never reach the scanner.
- If the identity has `roles/owner` or `roles/editor` bound directly, the scan stops and asks you to confirm (`--allow-write-identity`); the scan itself stays read-only.
