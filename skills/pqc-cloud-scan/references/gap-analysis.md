# Gap analysis: finding what the built-in checks missed

The scanner is deterministic and only checks what its collectors cover (see `coverage.md`). Gap analysis is your job on top of it: judge which other things in the user's cloud could hold quantum-vulnerable cryptography, check carefully, and report them separately and honestly.

## What you may look at

- `coverage.json`: what was not checked, why, and the permission needed.
- `inventory.json`: what the scanner found, in verbose mode only.
- v0.1 has no environment map (a list of every resource type present). To see what a cloud contains beyond the collectors, use single read-only list calls from the families below.

## Exploration rules

1. **Verbose mode only.** In summary mode, report types and counts from the totals and coverage, and run nothing.
2. **One read command per call.** `describe`, `list`, `get`, `show`, `lookup` or `search` verbs only. No pipes, `&&`, `;` or `$(...)`: the guard denies any chain that contains a cloud CLI.
3. **Metadata only.** Never read secret values, parameter values, app settings, environment variables, startup scripts, user data, blobs, objects or tokens. The guard blocks the common ones; don't try variants.
4. **Stay in scope.** Only the accounts, projects and subscriptions the user chose.
5. **Ask for the narrowest call**: a list or describe on one service family, not everything.
6. **If a call is denied by the guard, drop it.** Don't look for another way to get the same data. Say what you couldn't check.
7. **Mark confidence.** Anything you find this way is lower confidence than the scan: you read it once, by hand, and the post-quantum status is your judgment against documentation.
8. **Don't classify as safe or hybrid** without an official source you can cite.

## Service families not yet collected

These can carry keys, certificates, TLS/SSH/IKE settings or signing, and have no collector in v0.1. For each, the call to look with and what to check.

### AWS

| Family | Read | Look for |
|---|---|---|
| ACM Private CA | `acm-pca list-certificate-authorities` | `KeyAlgorithm`, `SigningAlgorithm`: RSA or ECDSA roots |
| Cognito user pools | `cognito-idp list-user-pools`, `describe-user-pool` | Tokens signed RS256 (AWS-managed, no fix yet) |
| IAM OIDC and SAML providers | `iam list-open-id-connect-providers`, `list-saml-providers` | Signing certificates of the external identity provider |
| AWS Signer | `signer list-signing-profiles` | `platformId` ending in an ECDSA or RSA scheme |
| SES DKIM | `sesv2 get-email-identity` | `DkimAttributes` key length (1024-bit is weak today) |
| Route 53 DNSSEC | `route53 get-dnssec` | Key-signing keys (ECC) |
| EKS | `eks describe-cluster` | Cluster CA, `encryptionConfig` |
| OpenSearch | `opensearch describe-domains` | `DomainEndpointOptions.TLSSecurityPolicy` |
| IoT Core | `iot describe-domain-configuration` | `TlsConfig.SecurityPolicy`, device certificates |
| Client VPN | `ec2 describe-client-vpn-endpoints` | Certificate authentication, server certificate |
| CloudHSM | `cloudhsmv2 describe-clusters` | Keys inside the HSM are not visible |
| AppSync, App Runner | `appsync list-graphql-apis`, `apprunner list-services` | AWS-managed TLS; post-quantum status undocumented |
| Direct Connect MACsec | `directconnect describe-connections` | `macSecCapable`, encryption mode |
| Clients calling AWS APIs | CloudTrail `lookup-events` | `tlsDetails.keyExchange` showing a classical group (read only the TLS fields, not the request contents) |

### Google Cloud

| Family | Read | Look for |
|---|---|---|
| Certificate Authority Service | `privateca roots list`, `pools list` | CA `keySpec.algorithm` |
| Workload Identity Federation | `iam workload-identity-pools providers list` | OIDC or SAML providers |
| Cloud DNS DNSSEC | `dns managed-zones list` | `dnssecConfig.defaultKeySpecs` |
| GKE | `container clusters list` | Cluster CA, `databaseEncryption` |
| Binary Authorization | `container binauthz attestors list` | `pkixPublicKey.signatureAlgorithm` |
| Cloud KMS import jobs, EKM | `kms import-jobs list`, key `protectionLevel` | RSA wrapping of imported material, external key managers |
| Backend services and Cloud CDN origins | `compute backend-services list` | Backend `protocol`, origin TLS |
| App Engine custom domains | `app domain-mappings list`, `app ssl-certificates list` | Certificate and SSL settings of custom domains; default URLs use Google-managed TLS |
| Interconnect MACsec | `compute interconnects list` | `macsec` settings |

### Azure

| Family | Read | Look for |
|---|---|---|
| Managed HSM | `keyvault list --resource-type hsm` | Keys need a local reader role; report access, not contents |
| App Service certificates | `webapp config ssl list` | Key algorithm |
| API Management | `apim list` | Protocol and cipher settings, custom host names |
| PaaS endpoints (Storage, SQL, PostgreSQL, MySQL, Cosmos DB, Service Bus, Event Hubs) | list calls | `minimumTlsVersion` and similar: provider-managed |
| Entra app registrations and service principals | `ad app list` (needs Graph read access; `ad app credential list` is blocked) | Certificate credentials |
| Azure DNS DNSSEC | `network dns zone list` | Signing key algorithms |
| AKS | `aks list` | Cluster CA, KMS integration |
| ExpressRoute Direct MACsec | `network express-route port list` | `macSecConfig` |
| Front Door classic and CDN classic | `network front-door list`, `cdn profile list` | No post-quantum option; migrate to Standard or Premium |

## Don't explore these

These reads return environment variables, credentials or scripts, so the guard blocks them. Don't look for another way in; say they weren't explored.

- AWS: `lambda list-functions` and `get-function*` (so Lambda function URLs can't be enumerated), `apprunner describe-service`, `amplify list-apps`/`get-app`/`list-branches`/`get-branch`.
- Google Cloud: `gcloud run ...` (any Cloud Run command), `functions list|describe`, `app versions list|describe`, `compute instances list|describe` and `compute project-info describe` (metadata and startup scripts). Default Cloud Run and Cloud Functions URLs use Google-managed TLS; custom domains behind a load balancer are already covered by the load balancer check.
- Azure: `containerapp secret list|show`, `webapp config appsettings list`, `functionapp config appsettings list`.

## Not through cloud APIs

Application TLS, SSH servers and in-cluster ingress inside workloads can't be seen from cloud configuration. Don't speculate about them; say they need a host or network scanner.

## Output

Write two sections after the scan results, separate from the built-in findings.

**Found by analysis** (lower confidence, not in the scan totals). For each item: cloud, scope, region, service, resource type and count (name only in verbose mode), the identifier you read (for example a key algorithm or policy name), why it matters (urgent or later), and the source you used for the post-quantum status. If you couldn't verify the status, say so and don't call it safe.

**Suggested new checks.** One GitHub issue per missing check, ready to paste into the project's issue tracker:

```
Title: Add check: <cloud> <service> <what to read>

Service: <cloud and service>
Why it matters: <crypto it holds and whether it is key exchange (urgent) or signatures (later)>
API and fields: <exact CLI command or REST call, and the fields to classify>
Permission needed: <the read action or role>
Classification: <vulnerable | hybrid | safe | unknown, with the identifiers that decide it>
Fix status: <fix available | no fix available yet | no fix without replacing it | unconfirmed>, with an official source URL
Sample (redacted): <the relevant JSON, with account IDs, names, ARNs, domains and keys replaced by placeholders>
```

Redact everything that identifies the user's environment before showing a sample: account and project IDs, resource names, ARNs, hostnames, IP addresses and any key material.
