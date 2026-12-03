# Coverage: what v1.0 checks, and what it doesn't

The scanner reads cloud configuration through the AWS, gcloud and Azure CLIs. It never reads secret values or data. What it can't read is reported as "not checked" with the permission that would fix it, never as fine.

Classification: **vulnerable** (RSA, elliptic-curve or classical key exchange only), **hybrid** (ML-KEM alongside a classical exchange), **safe** (post-quantum or symmetric), **unknown** (readable, but the provider doesn't document its post-quantum status). Classifying as hybrid or safe needs a verified official source; see `estimates.md`.

## The NSA inventory list

Vulnerable keys, certificates and VPN groups on P-256, Curve25519 (X25519, Ed25519), secp256k1 or a deprecated Diffie-Hellman group (IKE groups 22 to 24) are marked "NSA: inventory now" and counted in the summary's first row. The curve is read from: AWS KMS key specs, ACM key algorithms, Transfer Family host keys, EC2 key-pair types and VPN DH groups; Google Cloud KMS algorithms and SSH key types; Azure Key Vault keys and certificates, SSH key types, VPN DH groups and Front Door custom key-exchange groups.

The curve is not read for: TLS policies on load balancers, CloudFront, API Gateway and Application Gateway (policy name only); AWS IAM server certificates and Google Cloud SSL and Certificate Manager certificates (key type not read); Google Cloud VPN (IKE version only).

## Checked in v1.0

### AWS (one account per CLI profile; all signed-in profiles, or the ones you name)

- KMS keys, including keys the identity can't describe (reported as not checked)
- ACM certificates, with what uses them
- IAM server certificates (public certificate only)
- ALB and NLB listeners and their TLS policies
- Classic Load Balancers
- CloudFront distributions
- API Gateway: REST APIs and custom domains, HTTP and WebSocket APIs
- Transfer Family: security policy and host keys
- Site-to-Site VPN tunnels
- EC2 key pairs
- RDS and Aurora certificate authorities

### Google Cloud

- Cloud KMS keys, every version that still holds key material (destroyed versions are skipped)
- Load balancer SSL policies and target proxies
- Classic Compute SSL certificates
- Certificate Manager
- Cloud VPN and HA VPN
- Service-account keys
- SSH keys in project and instance metadata
- Cloud SQL server CAs

### Azure

- Key Vault keys and certificates
- Front Door Standard and Premium
- Application Gateway
- App Service (status)
- VPN Gateway
- VM SSH keys
- Customer-managed keys for Storage and disks

## Not checked in v1.0

Coming in quick releases (design section 21):

- Usage ("is it in use?") and "what depends on it" links beyond certificates
- Clients calling AWS APIs over classical TLS (CloudTrail sample)
- Private CA, Cognito, IAM OIDC and SAML providers, SES DKIM, DNSSEC (Route 53, Cloud DNS, Azure DNS)
- EKS, GKE, AKS cluster certificate authorities
- Certificate Authority Service, Workload Identity Federation
- SQL TDE, Managed HSM keys, Entra app credentials, Front Door classic
- The environment map, CBOM, comparison with the last run, and the exceptions file

## Can't be seen through cloud APIs

- TLS, SSH and VPN inside workloads (apps on VMs, containers, in-cluster ingress)
- Source code, container images, binaries and hosts
- Live TLS handshakes
- Keys inside HSMs and external key managers
- Which clients call a cloud API with which key exchange, on GCP and Azure
- Kubernetes resources inside the cluster

## Not covered by design

- Applying fixes
- Continuous monitoring or alerting
- Government and sovereign clouds (AWS GovCloud, Azure Government, Google sovereign offerings)
- Scanning a whole AWS Organization from one identity (today each account needs its own CLI profile)

## Other tools

Other open-source tools cover parts of this: AWS's PQC readiness sample on AWS Config, QTrace, quantum-scan-cli, certagility, Krypton and CertPing. For application code, binaries and live endpoints, use a code or network scanner.
