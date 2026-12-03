# Azure: create a read-only identity

pqc-cloud-scan only reads. It stops (exit code 4) if the signed-in identity can write, unless you pass `--allow-write-identity`, so a dedicated read-only identity is the cleanest way to run it.

## 1. Create the identity

A service principal (recommended for CI or a shared machine), with a certificate instead of a password. Without `--role` and `--scopes`, `create-for-rbac` assigns no role, so the roles are granted separately below:

```bash
az ad sp create-for-rbac --name pqc-cloud-scan-reader --create-cert
# note appId and tenant from the output; fileWithCertAndPrivateKey is a PEM file only you can read. Then:
az login --service-principal --username <appId> --certificate <path-to-pem> --tenant <tenant>
```

Never put a client secret or password on the command line: it ends up in your shell history and is visible to other processes. In CI, prefer workload identity federation (a federated credential on the app registration, for example GitHub Actions `azure/login` with OIDC), which needs no secret at all.

Or use a dedicated user or group. In all cases grant roles at subscription scope only (below). Never grant Owner, Contributor or User Access Administrator.

## 2. Grant the managed roles

Run these as someone who can assign roles. Repeat for each subscription (`<SUB>` is the subscription ID, `<WHO>` the appId or user principal name):

```bash
az role assignment create --assignee <WHO> --role Reader --scope /subscriptions/<SUB>
az role assignment create --assignee <WHO> --role "Key Vault Reader" --scope /subscriptions/<SUB>
```

- `Reader` covers every management-plane read the scan makes, including the Key Vault key list (ARM `vaults/keys`).
- `Key Vault Reader` is needed only for Key Vault **certificates**, which are read from the data plane (metadata and key properties, never secret values). It works on vaults that use Azure RBAC.
- Vaults that still use **access policies**: add a policy for the identity with only the certificate `list` and `get` permissions and nothing else.
- Vaults behind a firewall or private endpoint also need the scanning machine to be allowed. If the data plane is denied the scan reports that vault as `partial` and continues.
- Managed HSM keys are not read.

## 3. Minimal permission list

This must match `python3 skills/pqc-cloud-scan/scripts/scan.py permissions --cloud azure`.

Access check (all scans):
- `Microsoft.Resources/subscriptions/read`
- `Microsoft.Resources/subscriptions/resourceGroups/read`
- `Microsoft.Authorization/roleAssignments/read` (to tell whether the identity could write; if missing the identity is reported as `unknown`)

Per collector:
- `azure.keyvault_keys`: `Microsoft.KeyVault/vaults/read`, `Microsoft.KeyVault/vaults/keys/read`
- `azure.keyvault_certs`: `Microsoft.KeyVault/vaults/read`, `Microsoft.KeyVault/vaults/certificates/read` (data action; role: Key Vault Reader)
- `azure.frontdoor`: `Microsoft.Cdn/profiles/read`, `Microsoft.Cdn/profiles/customDomains/read`, `Microsoft.Cdn/profiles/afdEndpoints/read`
- `azure.appgw`: `Microsoft.Network/applicationGateways/read`
- `azure.appservice`: `Microsoft.Web/sites/read`
- `azure.vpngw`: `Microsoft.Network/connections/read`
- `azure.vm_ssh`: `Microsoft.Compute/virtualMachines/read`, `Microsoft.Compute/sshPublicKeys/read`
- `azure.cmk`: `Microsoft.Storage/storageAccounts/read`, `Microsoft.Compute/diskEncryptionSets/read`

## 4. What the scan never does

It does not read secret values, app settings, connection strings, certificate bodies, SSH key material or startup scripts, and it never installs Azure CLI extensions (`AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no`). `az rest` is used only for GET requests to a short list of `management.azure.com` URLs.

## 5. Run it

```bash
az login                       # or the certificate login above
python3 skills/pqc-cloud-scan/scripts/scan.py preflight --clouds azure --azure-all-subscriptions
python3 skills/pqc-cloud-scan/scripts/scan.py scan --mode verbose --clouds azure --azure-all-subscriptions
```
