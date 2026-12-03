"""AWS adapter and collectors. Read-only: every call is a describe/list/get on the allowlist.

Collectors keep only the fields they classify. Names, tags, policies, pre-shared keys and
anything else returned by the API are dropped."""
from __future__ import annotations

import os
from typing import Dict, List, Optional

from .. import registry
from ..context import ScanContext
from ..errors import CallError
from ..model import Asset, CryptoUse
from ..preflight import Identity, Scope
from .base import BaseAdapter

WRITE_POLICIES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")
READ_POLICIES = ("arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess")
ACM_KEY_TYPES = ("RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                 "EC_prime256v1", "EC_secp384r1", "EC_secp521r1")


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _items(value, *keys) -> list:
    """First list found under any of keys; the AWS CLI is inconsistent about key casing."""
    if isinstance(value, list):  # a --query projection already returns the list
        return value
    d = _as_dict(value)
    for k in keys:
        v = d.get(k)
        if isinstance(v, list):
            return v
    return []


def _arn_tail(arn: str) -> str:
    return (arn or "").rsplit("/", 1)[-1]


def _console(region: str, path: str) -> str:
    return f"https://{region}.console.aws.amazon.com/{path}"


# Projections: the API returns more than we classify (for example VPN pre-shared keys). Ask only for
# the fields the collector reads, so secrets are never returned to the scanner at all.
VPN_QUERY = ("VpnConnections[].{VpnConnectionId:VpnConnectionId,State:State,"
             "Options:{TunnelOptions:Options.TunnelOptions[].{OutsideIpAddress:OutsideIpAddress,"
             "Phase1DHGroupNumbers:Phase1DHGroupNumbers,Phase2DHGroupNumbers:Phase2DHGroupNumbers}}}")
CLOUDFRONT_QUERY = ("DistributionList.Items[].{Id:Id,ARN:ARN,DomainName:DomainName,"
                    "ViewerCertificate:{MinimumProtocolVersion:ViewerCertificate.MinimumProtocolVersion},"
                    "Origins:{Items:Origins.Items[].{CustomOriginConfig:{OriginProtocolPolicy:"
                    "CustomOriginConfig.OriginProtocolPolicy}}}}")
TRANSFER_QUERY = "Server.{Arn:Arn,ServerId:ServerId,Protocols:Protocols,SecurityPolicyName:SecurityPolicyName}"
RDS_QUERY = ("DBInstances[].{DBInstanceIdentifier:DBInstanceIdentifier,DBInstanceArn:DBInstanceArn,"
             "CACertificateIdentifier:CACertificateIdentifier,Engine:Engine}")

# ---------------------------------------------------------------- adapter

PROBE_REGION = "us-east-1"
# Errors that mean "part of this collector's resources can't be read", recorded as partial coverage.
_PARTIAL_KINDS = ("access_denied", "blocked_by_policy", "throttled")


def configured_region(profile: Optional[str], env=None) -> str:
    """The region the AWS CLI would use for this profile: AWS_REGION or AWS_DEFAULT_REGION, else the
    `region` line of the profile's section in the CLI config file. Only that one line is read."""
    env = os.environ if env is None else env
    region = env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION")
    if region:
        return region.strip()
    profile = profile or env.get("AWS_DEFAULT_PROFILE") or "default"
    wanted = {"default", "profile default"} if profile == "default" else {f"profile {profile}"}
    path = env.get("AWS_CONFIG_FILE") or os.path.join(os.path.expanduser("~"), ".aws", "config")
    section = None
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as fh:
            for line in fh:
                text = line.strip()
                if text.startswith("[") and text.endswith("]"):
                    section = " ".join(text[1:-1].split())
                elif section in wanted and "=" in text:
                    key, value = text.split("=", 1)
                    if key.strip() == "region":
                        return value.strip()
    except (OSError, UnicodeDecodeError):
        return ""
    return ""

class Adapter(BaseAdapter):
    name = "aws"
    cli = "aws"
    operations = [
        ("configure", "list-profiles"),
        ("sts", "get-caller-identity"),
        ("ec2", "describe-regions"),
        ("iam", "list-attached-role-policies"),
        ("iam", "list-attached-user-policies"),
    ]
    permissions = ["ec2:DescribeRegions", "iam:ListAttachedRolePolicies", "iam:ListAttachedUserPolicies"]

    def _ctx(self, runner, scope: Scope) -> ScanContext:
        return ScanContext("aws", scope, runner, "adapter")

    def _caller(self, runner, profile: Optional[str]) -> dict:
        scope = Scope(cloud="aws", id="", label="", profile=profile)
        return _as_dict(self._ctx(runner, scope).call(["sts", "get-caller-identity"]))

    def _regions(self, runner, scope: Scope) -> List[str]:
        out = self._ctx(runner, scope).call(
            ["ec2", "describe-regions", "--filters", "Name=opt-in-status,Values=opt-in-not-required,opted-in"],
            "us-east-1")
        names = sorted(r.get("RegionName", "") for r in _items(out, "Regions") if r.get("RegionName"))
        return names or ["us-east-1"]

    def _scope_for(self, runner, profile: Optional[str], regions: List[str], label: str = "") -> Scope:
        who = self._caller(runner, profile)
        account = who.get("Account", "")
        label = label.replace("{account}", account) or f"{profile or 'default'} ({account})"
        scope = Scope(cloud="aws", id=account, label=label, profile=profile)
        scope.regions = list(regions) or self._regions(runner, scope)
        return scope

    def list_scopes(self, runner) -> List[Scope]:
        out = runner.run("aws", ["configure", "list-profiles"])
        if isinstance(out, str):
            profiles = [p.strip() for p in out.splitlines() if p.strip()]
        elif isinstance(out, list):
            profiles = [str(p) for p in out]
        else:
            profiles = []
        if not profiles:  # no config file: environment keys, an instance or container role may still work
            try:
                return self.default_scopes(runner)
            except CallError:
                return []
        scopes = []
        for p in profiles:
            try:
                scopes.append(self._scope_for(runner, p, []))
            except CallError as e:
                if e.kind == "not_signed_in":  # shown, so the user learns to sign in again
                    scopes.append(Scope(cloud="aws", id="", label=p, profile=p, status="sign-in expired"))
                # any other failure (no access to the role, a broken profile): not reachable, left out
        return scopes

    def default_scopes(self, runner) -> List[Scope]:
        profile = os.environ.get("AWS_PROFILE") or None
        if profile:
            return [self._scope_for(runner, profile, [])]
        # No --profile: the CLI's own credential chain decides (environment keys, web identity,
        # container or instance roles, AWS_DEFAULT_PROFILE, the default profile).
        return [self._scope_for(runner, None, [], "account {account} (default credentials)")]

    def resolve(self, runner, requested: List[str], regions: List[str]) -> List[Scope]:
        return [self._scope_for(runner, p, list(regions)) for p in requested]

    def probe_region(self, scope: Scope) -> Optional[str]:
        """Organization policies (SCPs) often deny every region but a few, so the access check never
        probes the alphabetically first region. It uses the profile's configured region if the scan
        covers it, else us-east-1 (where global services live, so SCPs almost always allow it)."""
        regions = list(scope.regions or [])
        if not regions:
            return PROBE_REGION
        for r in (configured_region(scope.profile), PROBE_REGION):
            if r and r in regions:
                return r
        return regions[0]

    def region_reachable(self, runner, scope: Scope, region: str) -> bool:
        """STS has an endpoint in every enabled region: if it answers there, the network is fine."""
        try:
            self._ctx(runner, scope).call(["sts", "get-caller-identity"], region)
            return True
        except CallError:
            return False

    def identity(self, runner, scope: Scope) -> Identity:
        who = self._caller(runner, scope.profile)
        arn = who.get("Arn", "")
        ctx = self._ctx(runner, scope)
        if arn.endswith(":root"):
            return Identity(principal=arn, kind="root", can_write="yes",
                            write_reason="the account root user can do anything")
        kind, argv, key = "unknown", None, ""
        tail = arn.split(":", 5)[-1] if arn.count(":") >= 5 else ""
        parts = tail.split("/")
        if tail.startswith("assumed-role/") and len(parts) >= 2:
            kind, key = "role", parts[1]
            argv = ["iam", "list-attached-role-policies", "--role-name", key]
        elif tail.startswith("user/") and len(parts) >= 2:
            kind, key = "user", parts[-1]
            argv = ["iam", "list-attached-user-policies", "--user-name", key]
        if argv is None:
            return Identity(principal=arn or "unknown", kind=kind, can_write="unknown",
                            write_reason="could not tell which policies apply")
        try:
            out = ctx.call(argv)
        except CallError:
            return Identity(principal=arn, kind=kind, can_write="unknown",
                            write_reason="could not list attached policies")
        names = [p.get("PolicyName", "") for p in _items(out, "AttachedPolicies")]
        broad = [n for n in names if n in WRITE_POLICIES]
        if broad:
            return Identity(principal=arn, kind=kind, can_write="yes",
                            write_reason="has " + ", ".join(broad))
        return Identity(principal=arn, kind=kind, can_write="unknown",
                        write_reason="no broad write policy attached directly; inline or group policies not checked")

    def sign_in_hint(self, scope: Optional[Scope]) -> str:
        profile = getattr(scope, "profile", None) if scope is not None else None
        if profile:
            return f"Sign in with: aws sso login --profile {profile}   (or refresh the credentials for that profile)"
        return "Sign in with: aws sso login --profile <profile>   (or set AWS_PROFILE / AWS credentials)"

    def grant_instructions(self, identity, scope: Scope, missing_permissions: List[str]) -> str:
        principal = getattr(identity, "principal", "") or "your identity"
        kind = getattr(identity, "kind", "")
        lines = ["Missing read permissions: " + ", ".join(missing_permissions), ""]
        pols = " ".join(READ_POLICIES)
        if kind == "user":
            user = principal.rsplit("/", 1)[-1]
            lines.append("Attach the two AWS managed read-only policies to the user (needs IAM admin):")
            for arn in READ_POLICIES:
                lines.append(f"  aws iam attach-user-policy --user-name {user} --policy-arn {arn}")
        elif kind == "role":
            parts = principal.split("/")
            role = parts[1] if len(parts) > 1 else "<role-name>"
            lines.append("Attach the two AWS managed read-only policies to the role (needs IAM admin).")
            lines.append("For an IAM Identity Center role, add them to the permission set instead.")
            for arn in READ_POLICIES:
                lines.append(f"  aws iam attach-role-policy --role-name {role} --policy-arn {arn}")
        else:
            lines.append(f"Attach these AWS managed policies to the identity: {pols}")
        lines.append("Console path: IAM > Users or Roles > the identity > Add permissions > Attach policies > "
                     "SecurityAudit and ViewOnlyAccess.")
        return "\n".join(lines)


ADAPTER = Adapter()
registry.register_adapter(ADAPTER)


def _use(function: str, kind: str, identifier: str, evidence: str) -> CryptoUse:
    return CryptoUse(function=function, kind=kind, identifier=identifier, evidence=evidence)


def _asset(ctx: ScanContext, region: str, service: str, resource_type: str, name: str, native_id: str,
           console_url: str = "", **attributes) -> Asset:
    return Asset(cloud="aws", scope=ctx.scope.id, region=region, service=service, resource_type=resource_type,
                 name=name, native_id=native_id, console_url=console_url,
                 attributes={k: v for k, v in attributes.items() if v is not None})


# ---------------------------------------------------------------- KMS

KMS_USAGE_FUNCTION = {"SIGN_VERIFY": "signature", "KEY_AGREEMENT": "key_exchange",
                      "ENCAPSULATE_DECAPSULATE": "key_exchange", "GENERATE_VERIFY_MAC": "mac",
                      "ENCRYPT_DECRYPT": "encryption"}
KMS_SKIP_STATES = ("PendingDeletion", "PendingReplicaDeletion")


@registry.collector(cloud="aws", name="aws.kms", service="kms", regional=True,
                    operations=[("kms", "list-keys"), ("kms", "describe-key"), ("kms", "list-aliases")],
                    permissions=["kms:ListKeys", "kms:DescribeKey", "kms:ListAliases"],
                    probe=["kms", "list-keys", "--max-items", "1"])
def collect_kms(ctx: ScanContext, region: str) -> List[Asset]:
    keys = _items(ctx.call(["kms", "list-keys"], region), "Keys")
    aliases: Dict[str, str] = {}
    try:
        for a in _items(ctx.call(["kms", "list-aliases"], region), "Aliases"):
            target = a.get("TargetKeyId")
            if target and target not in aliases:
                aliases[target] = a.get("AliasName", "")
    except CallError as e:
        if e.kind not in ("access_denied", "blocked_by_policy"):
            raise
        ctx.partial("key aliases not readable (names shown as key IDs)", "kms:ListAliases")
    assets = []
    for k in keys:
        key_id = k.get("KeyId")
        if not key_id:
            continue
        try:
            meta = _as_dict(_as_dict(ctx.call(["kms", "describe-key", "--key-id", key_id], region)).get("KeyMetadata"))
        except CallError as e:
            if e.kind in _PARTIAL_KINDS:
                ctx.partial("some KMS keys could not be described (key policy denies DescribeKey)",
                            "kms:DescribeKey on those keys")
                continue
            if e.kind == "not_found":
                continue
            raise
        state = meta.get("KeyState", "")
        if state in KMS_SKIP_STATES:
            continue
        spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec") or ""
        usage = meta.get("KeyUsage", "")
        if spec.startswith("ML_KEM"):
            function = "key_exchange"
        else:
            function = KMS_USAGE_FUNCTION.get(usage, "encryption")
        arn = meta.get("Arn") or k.get("KeyArn") or key_id
        a = _asset(ctx, region, "kms", "kms_key", aliases.get(key_id) or key_id, arn,
                   _console(region, f"kms/home?region={region}#/kms/keys/{key_id}"),
                   key_manager=meta.get("KeyManager", ""), key_state=state, key_usage=usage)
        a.crypto.append(_use(function, "aws.kms.key_spec", spec, "DescribeKey KeySpec"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- ACM

@registry.collector(cloud="aws", name="aws.acm", service="acm", regional=True,
                    operations=[("acm", "list-certificates"), ("acm", "describe-certificate")],
                    permissions=["acm:ListCertificates", "acm:DescribeCertificate"],
                    probe=["acm", "list-certificates", "--max-items", "1"])
def collect_acm(ctx: ScanContext, region: str) -> List[Asset]:
    # Without keyTypes, list-certificates returns only RSA_2048 certificates.
    out = ctx.call(["acm", "list-certificates", "--includes", "keyTypes=" + ",".join(ACM_KEY_TYPES)], region)
    assets = []
    for summ in _items(out, "CertificateSummaryList"):
        arn = summ.get("CertificateArn")
        if not arn:
            continue
        try:
            cert = _as_dict(_as_dict(ctx.call(["acm", "describe-certificate", "--certificate-arn", arn],
                                              region)).get("Certificate"))
        except CallError as e:
            if e.kind in _PARTIAL_KINDS:
                ctx.partial("some ACM certificates could not be described", "acm:DescribeCertificate")
                continue
            if e.kind == "not_found":
                continue
            raise
        in_use_by = list(cert.get("InUseBy") or [])
        algorithm = cert.get("KeyAlgorithm") or summ.get("KeyAlgorithm") or ""
        a = _asset(ctx, region, "acm", "acm_certificate", cert.get("DomainName") or summ.get("DomainName") or arn,
                   arn, _console(region, f"acm/home?region={region}#/certificates/{_arn_tail(arn)}"),
                   type=cert.get("Type") or summ.get("Type") or "", in_use="true" if in_use_by else "false")
        a.used_by = in_use_by
        a.crypto.append(_use("signature", "aws.acm.key_algorithm", algorithm, "DescribeCertificate KeyAlgorithm"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- IAM server certificates

@registry.collector(cloud="aws", name="aws.iam_server_certs", service="iam", regional=False,
                    operations=[("iam", "list-server-certificates")],
                    permissions=["iam:ListServerCertificates"],
                    probe=["iam", "list-server-certificates", "--max-items", "1"])
def collect_iam_server_certs(ctx: ScanContext, region: str) -> List[Asset]:
    out = ctx.call(["iam", "list-server-certificates"], "global")
    assets = []
    for c in _items(out, "ServerCertificateMetadataList"):
        name = c.get("ServerCertificateName", "")
        arn = c.get("Arn") or name
        a = _asset(ctx, "global", "iam", "iam_server_certificate", name, arn,
                   "https://console.aws.amazon.com/iam/home#/home")
        a.crypto.append(_use("signature", "aws.iam.server_cert", "x509", "ListServerCertificates (key type not read)"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- ELBv2 (ALB / NLB)

@registry.collector(cloud="aws", name="aws.elbv2", service="elbv2", regional=True,
                    operations=[("elbv2", "describe-load-balancers"), ("elbv2", "describe-listeners")],
                    permissions=["elasticloadbalancing:DescribeLoadBalancers",
                                 "elasticloadbalancing:DescribeListeners"],
                    probe=["elbv2", "describe-load-balancers", "--max-items", "1"])
def collect_elbv2(ctx: ScanContext, region: str) -> List[Asset]:
    lbs = _items(ctx.call(["elbv2", "describe-load-balancers"], region), "LoadBalancers")
    assets = []
    for lb in lbs:
        lb_arn = lb.get("LoadBalancerArn")
        lb_type = lb.get("Type", "")
        if not lb_arn or lb_type == "gateway":
            continue
        try:
            listeners = _items(ctx.call(["elbv2", "describe-listeners", "--load-balancer-arn", lb_arn], region),
                               "Listeners")
        except CallError as e:
            if e.kind in _PARTIAL_KINDS:
                ctx.partial("some load balancers' listeners could not be read",
                            "elasticloadbalancing:DescribeListeners")
                continue
            if e.kind == "not_found":
                continue
            raise
        for lis in listeners:
            policy = lis.get("SslPolicy")
            if lis.get("Protocol") not in ("HTTPS", "TLS") or not policy:
                continue
            arn = lis.get("ListenerArn") or f"{lb_arn}:{lis.get('Port', '')}"
            a = _asset(ctx, region, "elbv2", "elb_listener", f"{lb.get('LoadBalancerName', '')}:{lis.get('Port', '')}",
                       arn, _console(region, f"ec2/home?region={region}#LoadBalancer:loadBalancerArn={lb_arn}"),
                       internet_facing="true" if lb.get("Scheme") == "internet-facing" else "false",
                       lb_type=lb_type)
            a.crypto.append(_use("key_exchange", "aws.elb.ssl_policy", policy, "DescribeListeners SslPolicy"))
            assets.append(a)
    return assets


# ---------------------------------------------------------------- Classic ELB

@registry.collector(cloud="aws", name="aws.elb_classic", service="elb", regional=True,
                    operations=[("elb", "describe-load-balancers")],
                    permissions=["elasticloadbalancing:DescribeLoadBalancers"],
                    probe=["elb", "describe-load-balancers", "--max-items", "1"])
def collect_elb_classic(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for lb in _items(ctx.call(["elb", "describe-load-balancers"], region), "LoadBalancerDescriptions"):
        name = lb.get("LoadBalancerName", "")
        for ld in lb.get("ListenerDescriptions") or []:
            lis = _as_dict(ld.get("Listener"))
            if str(lis.get("Protocol", "")).upper() not in ("HTTPS", "SSL"):
                continue
            port = lis.get("LoadBalancerPort", "")
            a = _asset(ctx, region, "elb", "clb_listener", f"{name}:{port}",
                       f"arn:aws:elasticloadbalancing:{region}:{ctx.scope.id}:loadbalancer/{name}:{port}",
                       _console(region, f"ec2/home?region={region}#LoadBalancers:"),
                       internet_facing="true" if lb.get("Scheme") == "internet-facing" else "false")
            a.crypto.append(_use("key_exchange", "aws.clb.listener", "classic", "DescribeLoadBalancers Listener"))
            assets.append(a)
    return assets


# ---------------------------------------------------------------- CloudFront

@registry.collector(cloud="aws", name="aws.cloudfront", service="cloudfront", regional=False,
                    operations=[("cloudfront", "list-distributions")],
                    permissions=["cloudfront:ListDistributions"],
                    probe=["cloudfront", "list-distributions", "--max-items", "1", "--query", "DistributionList.Items[0].Id"])
def collect_cloudfront(ctx: ScanContext, region: str) -> List[Asset]:
    out = ctx.call(["cloudfront", "list-distributions", "--query", CLOUDFRONT_QUERY], "global")
    if isinstance(out, list):
        items = out
    else:
        out = _as_dict(out)
        dist_list = _as_dict(out.get("DistributionList"))
        items = dist_list.get("Items") if dist_list else out.get("Items")
    assets = []
    for d in items or []:
        dist_id = d.get("Id", "")
        viewer = _as_dict(d.get("ViewerCertificate"))
        min_proto = viewer.get("MinimumProtocolVersion") or "TLSv1"
        a = _asset(ctx, "global", "cloudfront", "cloudfront_distribution", d.get("DomainName") or dist_id,
                   d.get("ARN") or dist_id, f"https://console.aws.amazon.com/cloudfront/v4/home#/distributions/{dist_id}")
        a.crypto.append(_use("key_exchange", "aws.cloudfront.viewer", min_proto,
                             "ViewerCertificate.MinimumProtocolVersion"))
        origins = _as_dict(d.get("Origins")).get("Items") or []
        for o in origins:
            custom = _as_dict(o.get("CustomOriginConfig"))
            if custom and custom.get("OriginProtocolPolicy") in ("https-only", "match-viewer"):
                a.crypto.append(_use("key_exchange", "aws.cloudfront.origin", "origin-https",
                                     "Origins.CustomOriginConfig.OriginProtocolPolicy"))
                break
        assets.append(a)
    return assets


# ---------------------------------------------------------------- API Gateway

def _endpoint_type(config) -> str:
    types = _as_dict(config).get("types") or []
    return types[0] if types else ""


@registry.collector(cloud="aws", name="aws.apigateway", service="apigateway", regional=True,
                    operations=[("apigateway", "get-domain-names"), ("apigateway", "get-rest-apis"),
                                ("apigatewayv2", "get-apis"), ("apigatewayv2", "get-domain-names")],
                    permissions=["apigateway:GET"],
                    probe=["apigateway", "get-rest-apis", "--max-items", "1"])
def collect_apigateway(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    base = _console(region, "apigateway/main")
    v1_domains = set()
    for d in _items(ctx.call(["apigateway", "get-domain-names"], region), "items", "Items"):
        name = d.get("domainName", "")
        v1_domains.add(name.lower())
        a = _asset(ctx, region, "apigateway", "apigw_domain", name, d.get("domainNameArn") or name,
                   f"{base}/publish/domain-names?region={region}",
                   endpoint_type=_endpoint_type(d.get("endpointConfiguration")))
        a.crypto.append(_use("key_exchange", "aws.apigw.security_policy", d.get("securityPolicy") or "TLS_1_0",
                             "get-domain-names securityPolicy"))
        assets.append(a)
    for api in _items(ctx.call(["apigateway", "get-rest-apis"], region), "items", "Items"):
        etype = _endpoint_type(api.get("endpointConfiguration"))
        default = "TLS_1_2" if etype == "PRIVATE" else "TLS_1_0"
        a = _asset(ctx, region, "apigateway", "apigw_rest_api", api.get("name") or api.get("id", ""),
                   api.get("id", ""), f"{base}/apis?region={region}", endpoint_type=etype)
        a.crypto.append(_use("key_exchange", "aws.apigw.security_policy", api.get("securityPolicy") or default,
                             "get-rest-apis securityPolicy"))
        assets.append(a)
    for api in _items(ctx.call(["apigatewayv2", "get-apis"], region), "Items", "items"):
        a = _asset(ctx, region, "apigatewayv2", "apigw_v2_api", api.get("Name") or api.get("ApiId", ""),
                   api.get("ApiId", ""), f"{base}/apis?region={region}", protocol=api.get("ProtocolType", ""))
        a.crypto.append(_use("key_exchange", "aws.apigwv2.security_policy", "TLS_1_2",
                             "apigatewayv2 APIs are fixed at TLS 1.2"))
        assets.append(a)
    for d in _items(ctx.call(["apigatewayv2", "get-domain-names"], region), "Items", "items"):
        name = d.get("DomainName", "")
        if name.lower() in v1_domains:
            continue  # the same custom domain, already reported above with its real security policy
        configs = d.get("DomainNameConfigurations") or [{}]
        policy = _as_dict(configs[0]).get("SecurityPolicy") or "TLS_1_2"
        a = _asset(ctx, region, "apigatewayv2", "apigw_v2_domain", name, name,
                   f"{base}/publish/domain-names?region={region}")
        a.crypto.append(_use("key_exchange", "aws.apigwv2.security_policy", policy,
                             "apigatewayv2 get-domain-names SecurityPolicy"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- Transfer Family

@registry.collector(cloud="aws", name="aws.transfer", service="transfer", regional=True,
                    operations=[("transfer", "list-servers"), ("transfer", "describe-server"),
                                ("transfer", "list-host-keys")],
                    permissions=["transfer:ListServers", "transfer:DescribeServer", "transfer:ListHostKeys"],
                    probe=["transfer", "list-servers", "--max-items", "1"])
def collect_transfer(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for s in _items(ctx.call(["transfer", "list-servers"], region), "Servers"):
        server_id = s.get("ServerId")
        if not server_id:
            continue
        try:
            got = _as_dict(ctx.call(["transfer", "describe-server", "--server-id", server_id,
                                     "--query", TRANSFER_QUERY], region))
            server = _as_dict(got.get("Server")) or got
        except CallError as e:
            if e.kind in _PARTIAL_KINDS:
                ctx.partial("some Transfer Family servers could not be described", "transfer:DescribeServer")
                continue
            if e.kind == "not_found":
                continue
            raise
        protocols = server.get("Protocols") or []
        if protocols and "SFTP" not in protocols:
            continue  # FTPS/FTP/AS2 only: the SSH key exchange policy does not apply
        arn = server.get("Arn") or s.get("Arn") or server_id
        url = _console(region, f"transfer/home?region={region}#/servers/{server_id}")
        a = _asset(ctx, region, "transfer", "transfer_server", server_id, arn, url)
        a.crypto.append(_use("key_exchange", "aws.transfer.security_policy",
                             server.get("SecurityPolicyName") or "", "DescribeServer SecurityPolicyName"))
        assets.append(a)
        try:
            host_keys = _items(ctx.call(["transfer", "list-host-keys", "--server-id", server_id], region),
                               "HostKeys")
        except CallError as e:
            if e.kind in _PARTIAL_KINDS + ("not_found",):
                ctx.partial("some Transfer Family host keys could not be listed", "transfer:ListHostKeys")
                continue
            raise
        for hk in host_keys:
            hk_arn = hk.get("Arn") or f"{arn}/{hk.get('HostKeyId', '')}"
            h = _asset(ctx, region, "transfer", "transfer_host_key", f"{server_id}/{hk.get('HostKeyId', '')}",
                       hk_arn, url)
            h.crypto.append(_use("signature", "aws.transfer.host_key", hk.get("Type") or "", "ListHostKeys Type"))
            assets.append(h)
    return assets


# ---------------------------------------------------------------- Site-to-Site VPN

def _dh_groups(tunnel: dict) -> str:
    groups = set()
    for key in ("Phase1DHGroupNumbers", "Phase2DHGroupNumbers"):
        for g in tunnel.get(key) or []:
            v = g.get("Value") if isinstance(g, dict) else g
            if isinstance(v, int) or (isinstance(v, str) and v.isdigit()):
                groups.add(int(v))
    return "dh:" + ",".join(str(g) for g in sorted(groups)) if groups else "default"


@registry.collector(cloud="aws", name="aws.vpn", service="ec2", regional=True,
                    operations=[("ec2", "describe-vpn-connections")],
                    permissions=["ec2:DescribeVpnConnections"],
                    probe=["ec2", "describe-vpn-connections", "--query", "VpnConnections[0].VpnConnectionId"])
def collect_vpn(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for v in _items(ctx.call(["ec2", "describe-vpn-connections", "--query", VPN_QUERY], region), "VpnConnections"):
        if v.get("State") in ("deleted", "deleting"):
            continue
        vpn_id = v.get("VpnConnectionId", "")
        for t in _as_dict(v.get("Options")).get("TunnelOptions") or []:  # PreSharedKey is never read
            ip = t.get("OutsideIpAddress", "")
            a = _asset(ctx, region, "ec2", "vpn_tunnel", f"{vpn_id}/{ip}", f"{vpn_id}/{ip}",
                       _console(region, f"vpc/home?region={region}#VpnConnections:VpnConnectionId={vpn_id}"),
                       outside_ip=ip)
            a.crypto.append(_use("key_exchange", "aws.vpn.ike_groups", _dh_groups(t),
                                 "TunnelOptions Phase1/Phase2DHGroupNumbers"))
            assets.append(a)
    return assets


# ---------------------------------------------------------------- EC2 key pairs

@registry.collector(cloud="aws", name="aws.ec2_keypairs", service="ec2", regional=True,
                    operations=[("ec2", "describe-key-pairs")],
                    permissions=["ec2:DescribeKeyPairs"],
                    probe=["ec2", "describe-key-pairs"])
def collect_ec2_keypairs(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for k in _items(ctx.call(["ec2", "describe-key-pairs"], region), "KeyPairs"):
        name = k.get("KeyName", "")
        a = _asset(ctx, region, "ec2", "ec2_key_pair", name, k.get("KeyPairId") or name,
                   _console(region, f"ec2/home?region={region}#KeyPairs:"))
        a.crypto.append(_use("signature", "aws.ec2.key_type", k.get("KeyType") or "rsa", "DescribeKeyPairs KeyType"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- RDS

@registry.collector(cloud="aws", name="aws.rds", service="rds", regional=True,
                    operations=[("rds", "describe-db-instances")],
                    permissions=["rds:DescribeDBInstances"],
                    probe=["rds", "describe-db-instances", "--max-items", "1"])
def collect_rds(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for d in _items(ctx.call(["rds", "describe-db-instances", "--query", RDS_QUERY], region), "DBInstances"):
        ident = d.get("DBInstanceIdentifier", "")
        ca = d.get("CACertificateIdentifier")
        if not ca:
            continue
        a = _asset(ctx, region, "rds", "rds_instance", ident, d.get("DBInstanceArn") or ident,
                   _console(region, f"rds/home?region={region}#database:id={ident};is-cluster=false"),
                   engine=d.get("Engine", ""))
        a.crypto.append(_use("signature", "aws.rds.ca", ca, "DescribeDBInstances CACertificateIdentifier"))
        assets.append(a)
    return assets
