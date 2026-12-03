"""Google Cloud adapter and collectors (read-only, through gcloud).

Collectors are global per project (regional=False) and iterate locations themselves.
Only fields that are classified are kept: no certificate PEMs, no metadata values
other than SSH key type and comment. Instance and project metadata are read through a gcloud
projection that keeps only the ssh-keys and enable-oslogin items, so startup scripts and other
metadata never reach the scanner."""
from __future__ import annotations

import hashlib
import os
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

from .. import registry
from ..context import ScanContext
from ..errors import CallError
from ..model import Asset, CryptoUse
from ..preflight import Identity, Scope
from .base import BaseAdapter

CONSOLE = "https://console.cloud.google.com"
POOL = 4  # parallel calls inside one project's collector; the engine already runs collectors in parallel

IMPERSONATE_ENV = "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"
TOKEN_FILE_ENV = "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"
READ_ROLES = ("roles/viewer", "roles/iam.securityReviewer", "roles/cloudkms.viewer")

# gcloud's filter() projection runs inside the gcloud process: only these two metadata items are
# printed, so startup scripts, user data and every other metadata value never reach the scanner.
_SSH_ITEMS = 'filter("key=(ssh-keys enable-oslogin)")'
PROJECT_METADATA_FORMAT = f"--format=json(commonInstanceMetadata.items.{_SSH_ITEMS})"
INSTANCES_METADATA_FORMAT = f"--format=json(name,zone,metadata.items.{_SSH_ITEMS})"
PROJECT_PROBE_FORMAT = "--format=json(name)"
# The API returns sharedSecretHash (a hash of the tunnel's pre-shared key): ask only for what is classified.
VPN_TUNNELS_FORMAT = "--format=json(name,selfLink,region,ikeVersion)"


# ---------------------------------------------------------------- helpers

def _tail(url: str) -> str:
    return (url or "").rstrip("/").rsplit("/", 1)[-1]


def _region_of(url: str) -> str:
    """Region or zone-less location from a resource URL, else "global"."""
    parts = (url or "").split("/")
    for marker in ("regions", "locations"):
        if marker in parts:
            i = parts.index(marker)
            if i + 1 < len(parts):
                return parts[i + 1]
    return "global"


def _path_after_projects(url: str) -> str:
    i = (url or "").find("projects/")
    return url[i:] if i >= 0 else (url or "")


def _as_list(value) -> list:
    return value if isinstance(value, list) else []


def _config_str(value) -> str:
    """A `gcloud config get-value` result as a string ("" when unset)."""
    if isinstance(value, list):
        value = value[0] if value else ""
    value = value.strip() if isinstance(value, str) else ""
    return "" if value == "(unset)" else value


def _cli_env(runner) -> Dict[str, str]:
    """The environment gcloud runs with: this process's, plus the runner's sign-in options."""
    env = dict(os.environ)
    env.update(getattr(runner, "extra_env", None) or {})
    return env


def _pmap(fn: Callable, items: list) -> list:
    if not items:
        return []
    with ThreadPoolExecutor(max_workers=min(POOL, len(items))) as ex:
        return list(ex.map(fn, items))


def _soft(ctx: ScanContext, what: str, permission: str, fn: Callable, default):
    """Run fn(); not_enabled propagates (the engine records not_applicable), any other
    CallError becomes a partial-coverage note and `default`."""
    try:
        return fn()
    except CallError as e:
        if e.kind == "not_enabled":
            raise
        reason = {"access_denied": f"access denied reading {what}", "timeout": f"timeout reading {what}",
                  "throttled": f"throttled reading {what}"}.get(e.kind, f"could not read {what}")
        ctx.partial(reason, permission if e.kind == "access_denied" else "")
        return default


# ---------------------------------------------------------------- adapter

class Adapter(BaseAdapter):
    name = "gcp"
    cli = "gcloud"
    operations = [("projects", "list"), ("projects", "describe"), ("projects", "get-iam-policy"),
                  ("config", "get-value"), ("auth", "list")]  # config get-value: project, impersonation only
    permissions = ["resourcemanager.projects.get", "resourcemanager.projects.getIamPolicy"]

    def list_scopes(self, runner) -> List[Scope]:
        out = []
        for p in _as_list(runner.run("gcp", ["projects", "list"])):
            if p.get("lifecycleState", "ACTIVE") != "ACTIVE" or not p.get("projectId"):
                continue
            out.append(Scope(cloud="gcp", id=p["projectId"], label=p.get("name") or p["projectId"]))
        out.sort(key=lambda s: s.id)
        return out

    def default_scopes(self, runner) -> List[Scope]:
        pid = _config_str(runner.run("gcp", ["config", "get-value", "project"]))
        return [Scope(cloud="gcp", id=pid, label=pid)] if pid else []

    def resolve(self, runner, requested: List[str], regions: List[str]) -> List[Scope]:
        return [Scope(cloud="gcp", id=r, label=r) for r in requested]

    def _account(self, runner) -> str:
        for a in _as_list(runner.run("gcp", ["auth", "list", "--filter=status:ACTIVE"])):
            if a.get("account"):
                return a["account"]
        raise CallError("not_signed_in", "no active gcloud account")

    def _impersonated(self, runner) -> str:
        """The service account that acts when impersonating: the last one of a delegation chain, from
        --gcp-impersonate (passed to gcloud as an environment variable) or the gcloud property
        auth/impersonate_service_account. Looked up once per runner, not once per project."""
        cached = getattr(self, "_impersonation", None)
        if cached is not None and cached[0] is runner:
            return cached[1]
        chain = _cli_env(runner).get(IMPERSONATE_ENV, "")
        if not chain:
            try:
                chain = _config_str(runner.run("gcp", ["config", "get-value", "auth/impersonate_service_account"]))
            except CallError:
                chain = ""
        accounts = [a.strip() for a in chain.split(",") if a.strip()]
        acting = accounts[-1] if accounts else ""
        self._impersonation = (runner, acting)
        return acting

    def identity(self, runner, scope: Scope) -> Identity:
        acting = self._impersonated(runner)
        token_file = _cli_env(runner).get(TOKEN_FILE_ENV, "")
        if acting:  # the impersonated account is the one whose roles apply
            if not token_file:
                self._account(runner)  # the base credential must be signed in
            account, kind = acting, "service_account"
        elif token_file:  # an access token from a file: gcloud needs no stored account
            account, kind = "access token from file", "access_token"
        else:
            account = self._account(runner)
            kind = "service_account" if account.endswith(".gserviceaccount.com") else "user"
        runner.run("gcp", ["projects", "describe", scope.id])  # signed-in and project-visible check
        if kind == "access_token":
            return Identity(principal=account, kind=kind, can_write="unknown",
                            write_reason="the token's principal is not known, so its roles were not checked")
        can_write, reason = "unknown", ""
        try:
            policy = runner.run("gcp", ["projects", "get-iam-policy", scope.id]) or {}
            me = {f"serviceAccount:{account}"} if kind == "service_account" else {f"user:{account}"}
            for b in _as_list(policy.get("bindings")):
                if b.get("role") in ("roles/owner", "roles/editor") and me & set(b.get("members") or []):
                    can_write, reason = "yes", f"direct {b['role']} binding on the project"
                    break
        except CallError:
            pass
        return Identity(principal=account, kind=kind, can_write=can_write, write_reason=reason)

    def sign_in_hint(self, scope: Optional[Scope] = None) -> str:
        return ("Sign in with: gcloud auth login (or gcloud auth activate-service-account --key-file=KEY.json), "
                "then gcloud config set project PROJECT_ID.")

    def grant_instructions(self, identity, scope: Scope, missing_permissions: List[str]) -> str:
        principal = getattr(identity, "principal", "") or ""
        kind = getattr(identity, "kind", "user")
        note = ""
        if kind == "access_token" or not principal:
            member = "MEMBER"
            note = "Replace MEMBER with user:EMAIL or serviceAccount:EMAIL of the identity the scan runs as.\n"
        else:
            member = f"{'serviceAccount' if kind == 'service_account' else 'user'}:{principal}"
        cmds = [f"gcloud projects add-iam-policy-binding {scope.id} --member={member} --role={role}"
                for role in READ_ROLES]
        return ("Ask a project admin to run:\n  " + "\n  ".join(cmds) + "\n" + note +
                "Missing permissions: " + ", ".join(missing_permissions))


ADAPTER = Adapter()
registry.register_adapter(ADAPTER)


# ---------------------------------------------------------------- Cloud KMS

_PURPOSE_FUNCTION = {
    "ENCRYPT_DECRYPT": "encryption", "ASYMMETRIC_DECRYPT": "encryption", "RAW_ENCRYPT_DECRYPT": "encryption",
    "ASYMMETRIC_SIGN": "signature", "MAC": "mac", "KEY_ENCAPSULATION": "key_exchange",
}


KMS_SKIP_STATES = ("DESTROYED", "DESTROY_SCHEDULED")


def _kms_parts(name: str) -> Dict[str, str]:
    parts = (name or "").split("/")
    out = {}
    for k, label in (("locations", "location"), ("keyRings", "keyring"), ("cryptoKeys", "key"),
                     ("cryptoKeyVersions", "version")):
        if k in parts and parts.index(k) + 1 < len(parts):
            out[label] = parts[parts.index(k) + 1]
    return out


@registry.collector(
    cloud="gcp", name="gcp.kms", service="kms", regional=False,
    operations=[("kms", "locations", "list"), ("kms", "keyrings", "list"), ("kms", "keys", "list"),
                ("kms", "keys", "versions", "list")],
    permissions=["cloudkms.locations.list", "cloudkms.keyRings.list", "cloudkms.cryptoKeys.list",
                 "cloudkms.cryptoKeyVersions.list"],
    probe=["kms", "locations", "list"])
def collect_kms(ctx: ScanContext, region: str) -> List[Asset]:
    locations = [l.get("locationId") for l in _as_list(ctx.call(["kms", "locations", "list"])) if l.get("locationId")]

    def rings(loc):
        return _soft(ctx, f"key rings in {loc}", "cloudkms.keyRings.list",
                     lambda: _as_list(ctx.call(["kms", "keyrings", "list", "--location", loc])), [])

    keyrings = [(loc, r) for loc, found in zip(locations, _pmap(rings, locations)) for r in found]

    def keys(item):
        loc, ring = item
        rname = _tail(ring.get("name", ""))
        found = _soft(ctx, f"keys in key ring {rname}", "cloudkms.cryptoKeys.list",
                      lambda: _as_list(ctx.call(["kms", "keys", "list", "--keyring", rname, "--location", loc])), [])
        return [(loc, rname, k) for k in found]

    all_keys = [k for found in _pmap(keys, keyrings) for k in found]

    def versions(item):
        loc, rname, key = item
        kname = _tail(key.get("name", ""))
        found = _soft(ctx, f"versions of key {kname}", "cloudkms.cryptoKeyVersions.list",
                      lambda: _as_list(ctx.call(["kms", "keys", "versions", "list", "--key", kname,
                                                 "--keyring", rname, "--location", loc])), [])
        return [(loc, rname, key, v) for v in found]

    assets: List[Asset] = []
    for loc, rname, key, v in [x for found in _pmap(versions, all_keys) for x in found]:
        if v.get("state") in KMS_SKIP_STATES:
            continue  # no key material left (or about to be destroyed): nothing to fix
        algorithm = v.get("algorithm") or ""
        purpose = key.get("purpose") or ""
        parts = _kms_parts(v.get("name", ""))
        label = f"{rname}/{_tail(key.get('name', ''))}/v{parts.get('version', '?')}"
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=loc, service="kms", resource_type="kms_key_version",
                  name=label, native_id=v.get("name", ""),
                  console_url=f"{CONSOLE}/security/kms/key/manage/{loc}/{rname}/{_tail(key.get('name', ''))}"
                              f"/versions?project={ctx.scope.id}",
                  attributes={"state": v.get("state", ""), "protection_level": v.get("protectionLevel", ""),
                              "purpose": purpose, "key": _tail(key.get("name", "")), "key_ring": rname,
                              "location": loc})
        a.crypto.append(CryptoUse(function=_PURPOSE_FUNCTION.get(purpose, "encryption"),
                                  kind="gcp.kms.algorithm", identifier=algorithm, evidence="cryptoKeyVersion.algorithm"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- load balancers

@registry.collector(
    cloud="gcp", name="gcp.lb_tls", service="compute", regional=False,
    operations=[("compute", "ssl-policies", "list"), ("compute", "target-https-proxies", "list"),
                ("compute", "target-ssl-proxies", "list")],
    permissions=["compute.sslPolicies.list", "compute.targetHttpsProxies.list", "compute.targetSslProxies.list"],
    probe=["compute", "ssl-policies", "list"])
def collect_lb_tls(ctx: ScanContext, region: str) -> List[Asset]:
    policies = _as_list(ctx.call(["compute", "ssl-policies", "list"]))
    by_path: Dict[str, dict] = {}
    for p in policies:
        by_path[_path_after_projects(p.get("selfLink", ""))] = p
    assets: List[Asset] = []
    for kind, cmd in (("https", "target-https-proxies"), ("ssl", "target-ssl-proxies")):
        proxies = _soft(ctx, cmd, f"compute.{'targetHttpsProxies' if kind == 'https' else 'targetSslProxies'}.list",
                        lambda c=cmd: _as_list(ctx.call(["compute", c, "list"])), [])
        for px in proxies:
            ref = px.get("sslPolicy") or ""
            identifier = "DEFAULT"
            if ref:
                pol = by_path.get(_path_after_projects(ref))
                if pol is None:
                    ctx.partial(f"SSL policy {_tail(ref)} is not in this project and could not be read")
                    identifier = "UNKNOWN"
                else:
                    identifier = pol.get("postQuantumKeyExchange") or "DEFAULT"
            region_name = _region_of(px.get("selfLink", "")) if "/regions/" in (px.get("selfLink") or "") else "global"
            a = Asset(cloud="gcp", scope=ctx.scope.id, region=region_name, service="compute",
                      resource_type="lb_target_proxy", name=px.get("name", ""),
                      native_id=_path_after_projects(px.get("selfLink", "")) or px.get("name", ""),
                      console_url=f"{CONSOLE}/net-services/loadbalancing/list/loadBalancers?project={ctx.scope.id}",
                      attributes={"proxy_kind": kind,
                                  "location": "global" if region_name == "global" else "regional",
                                  "ssl_policy": _tail(ref) if ref else ""})
            a.crypto.append(CryptoUse(function="key_exchange", kind="gcp.lb.pq_kex", identifier=identifier,
                                      evidence="sslPolicy.postQuantumKeyExchange" if ref else "no SSL policy (default)"))
            assets.append(a)
    return assets


# ---------------------------------------------------------------- certificates

@registry.collector(
    cloud="gcp", name="gcp.ssl_certs", service="compute", regional=False,
    operations=[("compute", "ssl-certificates", "list")],
    permissions=["compute.sslCertificates.list"],
    probe=["compute", "ssl-certificates", "list"])
def collect_ssl_certs(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for c in _as_list(ctx.call(["compute", "ssl-certificates", "list"])):
        link = c.get("selfLink", "")
        managed = "true" if (c.get("type") == "MANAGED" or c.get("managed")) else "false"
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=_region_of(link), service="compute",
                  resource_type="compute_ssl_certificate", name=c.get("name", ""),
                  native_id=_path_after_projects(link) or c.get("name", ""),
                  console_url=f"{CONSOLE}/net-services/loadbalancing/advanced/sslCertificates/list?project={ctx.scope.id}",
                  attributes={"managed": managed})
        a.crypto.append(CryptoUse(function="signature", kind="gcp.compute.ssl_cert", identifier="x509",
                                  evidence="sslCertificate (classical X.509)"))
        assets.append(a)
    return assets


@registry.collector(
    cloud="gcp", name="gcp.certmanager", service="certificatemanager", regional=False,
    operations=[("certificate-manager", "certificates", "list")],
    permissions=["certificatemanager.certs.list"],
    probe=["certificate-manager", "certificates", "list"])
def collect_certmanager(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for c in _as_list(ctx.call(["certificate-manager", "certificates", "list"])):
        name = c.get("name", "")
        managed = "true" if c.get("managed") is not None and not c.get("selfManaged") else "false"
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=_region_of(name), service="certificatemanager",
                  resource_type="certmanager_certificate", name=_tail(name), native_id=name,
                  console_url=f"{CONSOLE}/security/ccm/list/certificates?project={ctx.scope.id}",
                  attributes={"managed": managed})
        a.crypto.append(CryptoUse(function="signature", kind="gcp.certmanager.cert", identifier="x509",
                                  evidence="Certificate Manager certificate (classical X.509)"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- VPN

@registry.collector(
    cloud="gcp", name="gcp.vpn", service="compute", regional=False,
    operations=[("compute", "vpn-tunnels", "list")],
    permissions=["compute.vpnTunnels.list"],
    probe=["compute", "vpn-tunnels", "list", "--format=json(name)"])
def collect_vpn(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for t in _as_list(ctx.call(["compute", "vpn-tunnels", "list", VPN_TUNNELS_FORMAT])):
        link = t.get("selfLink", "")
        ike = t.get("ikeVersion")
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=_region_of(t.get("region", "") or link),
                  service="compute", resource_type="vpn_tunnel", name=t.get("name", ""),
                  native_id=_path_after_projects(link) or t.get("name", ""),
                  console_url=f"{CONSOLE}/hybrid/vpn/list?project={ctx.scope.id}")
        a.crypto.append(CryptoUse(function="key_exchange", kind="gcp.vpn.ike",
                                  identifier=f"ikev{ike}" if ike else "ikev?", evidence="vpnTunnel.ikeVersion"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- service-account keys

@registry.collector(
    cloud="gcp", name="gcp.sa_keys", service="iam", regional=False,
    operations=[("iam", "service-accounts", "list"), ("iam", "service-accounts", "keys", "list")],
    permissions=["iam.serviceAccounts.list", "iam.serviceAccountKeys.list"],
    probe=["iam", "service-accounts", "list"])
def collect_sa_keys(ctx: ScanContext, region: str) -> List[Asset]:
    accounts = [s for s in _as_list(ctx.call(["iam", "service-accounts", "list"])) if s.get("email")]

    def keys(sa):
        found = _soft(ctx, f"keys of service account {sa['email']}", "iam.serviceAccountKeys.list",
                      lambda: _as_list(ctx.call(["iam", "service-accounts", "keys", "list",
                                                 "--iam-account", sa["email"], "--managed-by=user"])), [])
        return [(sa, k) for k in found]

    assets = []
    for sa, k in [x for found in _pmap(keys, accounts) for x in found]:
        if k.get("keyType") and k.get("keyType") != "USER_MANAGED":
            continue
        a = Asset(cloud="gcp", scope=ctx.scope.id, region="global", service="iam", resource_type="sa_key",
                  name=f"{sa['email']}/{_tail(k.get('name', ''))[:12]}", native_id=k.get("name", ""),
                  console_url=f"{CONSOLE}/iam-admin/serviceaccounts/details/{sa.get('uniqueId', '')}/keys"
                              f"?project={ctx.scope.id}",
                  attributes={"service_account": sa["email"], "key_type": k.get("keyType", "USER_MANAGED")})
        a.crypto.append(CryptoUse(function="signature", kind="gcp.iam.key_algorithm",
                                  identifier=k.get("keyAlgorithm", ""), evidence="serviceAccountKey.keyAlgorithm"))
        assets.append(a)
    return assets


# ---------------------------------------------------------------- SSH keys in metadata

def _ssh_keys_from_items(items) -> Tuple[List[Tuple[str, str]], str]:
    """Return ([(key_type, comment)], enable_oslogin). gcloud already printed only these two items;
    anything else that arrives is ignored."""
    keys: List[Tuple[str, str]] = []
    oslogin = ""
    for it in _as_list(items):
        k = it.get("key")
        if k == "enable-oslogin":
            oslogin = str(it.get("value", "")).upper()
        elif k == "ssh-keys":
            for line in str(it.get("value", "")).splitlines():
                tokens = line.strip().split()
                for i, t in enumerate(tokens[:2]):
                    t = t.split(":", 1)[-1]  # "user:ssh-rsa" -> "ssh-rsa"
                    if t.startswith(("ssh-", "ecdsa-", "sk-")):
                        keys.append((t, tokens[i + 2] if len(tokens) > i + 2 else ""))
                        break
    return keys, oslogin


def _ssh_assets(ctx: ScanContext, items, holder: str, region: str, evidence_where: str,
                console: str) -> List[Asset]:
    keys, oslogin = _ssh_keys_from_items(items)
    assets = []
    for ktype, comment in keys:
        digest = hashlib.sha256(f"{holder}|{ktype}|{comment}".encode("utf-8")).hexdigest()[:12]
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=region, service="compute", resource_type="ssh_key",
                  name=f"{holder}: {comment or ktype}", native_id=f"{holder}/{ktype}/{digest}", console_url=console,
                  attributes={"enable_oslogin": oslogin or "unset", "level": evidence_where})
        a.crypto.append(CryptoUse(function="signature", kind="gcp.ssh.key_type", identifier=ktype,
                                  evidence=f"{evidence_where} metadata ssh-keys"))
        assets.append(a)
    return assets


@registry.collector(
    cloud="gcp", name="gcp.ssh_metadata", service="compute", regional=False,
    operations=[("compute", "project-info", "describe"), ("compute", "instances", "list")],
    permissions=["compute.projects.get", "compute.instances.list"],
    probe=["compute", "project-info", "describe", PROJECT_PROBE_FORMAT])
def collect_ssh_metadata(ctx: ScanContext, region: str) -> List[Asset]:
    info = ctx.call(["compute", "project-info", "describe", PROJECT_METADATA_FORMAT]) or {}
    items = ((info.get("commonInstanceMetadata") or {}).get("items")) if isinstance(info, dict) else []
    assets = _ssh_assets(ctx, items, "project", "global", "project",
                         f"{CONSOLE}/compute/metadata/sshKeys?project={ctx.scope.id}")
    instances = _soft(ctx, "instance metadata", "compute.instances.list",
                      lambda: _as_list(ctx.call(["compute", "instances", "list", INSTANCES_METADATA_FORMAT])), [])
    for inst in instances:
        zone = _tail(inst.get("zone", ""))
        assets += _ssh_assets(ctx, (inst.get("metadata") or {}).get("items"), f"instance:{inst.get('name', '')}",
                              zone.rsplit("-", 1)[0] if zone else "global", "instance",
                              f"{CONSOLE}/compute/instancesDetail/zones/{zone}/instances/{inst.get('name', '')}"
                              f"?project={ctx.scope.id}")
    return assets


# ---------------------------------------------------------------- Cloud SQL

@registry.collector(
    cloud="gcp", name="gcp.cloudsql", service="sqladmin", regional=False,
    operations=[("sql", "instances", "list")],
    permissions=["cloudsql.instances.list"],
    probe=["sql", "instances", "list"])
def collect_cloudsql(ctx: ScanContext, region: str) -> List[Asset]:
    assets = []
    for i in _as_list(ctx.call(["sql", "instances", "list"])):
        settings = i.get("settings") or {}
        mode = (settings.get("serverCaMode") or (settings.get("ipConfiguration") or {}).get("serverCaMode")
                or i.get("serverCaMode") or "GOOGLE_MANAGED_INTERNAL_CA")
        a = Asset(cloud="gcp", scope=ctx.scope.id, region=i.get("region", "global"), service="sqladmin",
                  resource_type="cloudsql_instance", name=i.get("name", ""),
                  native_id=f"projects/{ctx.scope.id}/instances/{i.get('name', '')}",
                  console_url=f"{CONSOLE}/sql/instances/{i.get('name', '')}/overview?project={ctx.scope.id}")
        a.crypto.append(CryptoUse(function="signature", kind="gcp.sql.server_ca", identifier=mode,
                                  evidence="settings.serverCaMode"))
        assets.append(a)
    return assets
