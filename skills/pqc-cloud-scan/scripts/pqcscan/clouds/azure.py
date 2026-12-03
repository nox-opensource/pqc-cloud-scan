"""Azure adapter and collectors.

Everything is read-only. Ten kinds of read calls are used: `az account`, `az role assignment list`,
`az group list` (probe, and the resource-group list for VPN connections), `az keyvault list`, `az keyvault certificate list|show`, `az network
application-gateway list`, `az webapp list`, `az vm list`, `az sshkey list`, `az storage account list`,
`az disk-encryption-set list`, and `az rest --method get` on a few management.azure.com URLs.

`az rest` is used (instead of `az afd ...`) wherever the az command lives in an extension, because the
runner sets AZURE_EXTENSION_USE_DYNAMIC_INSTALL=no. Every `az rest` URL is checked against
REST_PATTERNS before the runner is called. Collectors keep only the fields they classify: no secret
values, app settings, certificate bodies or SSH key material.
"""
from __future__ import annotations

import re
from typing import Dict, List, Optional

from .. import registry
from ..errors import CallError, NotAllowed
from ..model import Asset, CryptoUse
from ..preflight import Identity, Scope
from .base import BaseAdapter

WRITE_ROLES = ("Owner", "Contributor", "User Access Administrator")
ARM = "https://management.azure.com"

# The only `az rest` GET URLs this module ever calls (the runner additionally enforces GET + ARM host).
# The host must be exactly management.azure.com; the path is matched case-insensitively, because
# ARM resource IDs often come back as ".../resourcegroups/..." or ".../microsoft.cdn/...".
_HOST = r"^https://management\.azure\.com"
_Q = r"\?api-version=[\w.-]+(&[^\s&#]+)*$"  # nextLink URLs append &$skiptoken=...
REST_PATTERNS = [re.compile(_HOST + "(?i:" + p + _Q + ")") for p in (
    # Virtual Network Gateway Connections - List exists only per resource group
    r"/subscriptions/[^/?]+/resourceGroups/[^/?]+/providers/Microsoft\.Network/connections",
    r"/subscriptions/[^/?]+/resourceGroups/[^/?]+/providers/Microsoft\.KeyVault/vaults/[^/?]+/keys",
    r"/subscriptions/[^/?]+/providers/Microsoft\.Cdn/profiles",
    r"/subscriptions/[^/?]+/resourceGroups/[^/?]+/providers/Microsoft\.Cdn/profiles/[^/?]+/(customDomains|afdEndpoints)",
)]


def _rest_get(ctx, url: str) -> List[dict]:
    """GET an ARM list URL (following nextLink) and return the concatenated `value` items."""
    items: List[dict] = []
    for _ in range(50):
        if not any(p.match(url) for p in REST_PATTERNS):
            raise NotAllowed(f"az rest URL is not one of the declared patterns: {url[:120]}")
        out = ctx.call(["rest", "--method", "get", "--url", url], scoped=False)
        if not isinstance(out, dict):
            break
        items.extend(v for v in (out.get("value") or []) if isinstance(v, dict))
        url = out.get("nextLink") or ""
        if not url:
            break
    return items


def _as_list(out) -> List[dict]:
    if isinstance(out, dict):
        out = out.get("value", [])
    return [x for x in (out or []) if isinstance(x, dict)]


def _portal(resource_id: str) -> str:
    return f"https://portal.azure.com/#@/resource{resource_id}" if resource_id.startswith("/") else ""


def _loc(item: dict) -> str:
    return str(item.get("location") or "global").lower()


def _key_identifier(kty, size, curve) -> str:
    tail = curve or size
    return f"{kty}-{tail}" if tail else str(kty or "unknown")


# --------------------------------------------------------------------------- adapter

class Adapter(BaseAdapter):
    name = "azure"
    cli = "az"
    operations = [("account", "list"), ("account", "show"), ("role", "assignment", "list")]
    permissions = ["Microsoft.Resources/subscriptions/read", "Microsoft.Resources/subscriptions/resourceGroups/read",
                   "Microsoft.Authorization/roleAssignments/read"]

    @staticmethod
    def _scope(item: dict) -> Scope:
        return Scope(cloud="azure", id=item["id"], label=item.get("name") or item["id"], regions=[])

    def list_scopes(self, runner) -> List[Scope]:
        out = runner.run("azure", ["account", "list"]) or []
        return [self._scope(a) for a in out
                if isinstance(a, dict) and a.get("id") and str(a.get("state", "")).lower() == "enabled"]

    def default_scopes(self, runner) -> List[Scope]:
        out = runner.run("azure", ["account", "show"])
        return [self._scope(out)] if isinstance(out, dict) and out.get("id") else []

    def resolve(self, runner, requested: List[str], regions: List[str]) -> List[Scope]:
        scopes = []
        for r in requested:
            out = runner.run("azure", ["account", "show", "--subscription", r])
            if isinstance(out, dict) and out.get("id"):
                scopes.append(self._scope(out))
        return scopes

    def identity(self, runner, scope: Scope) -> Identity:
        acct = runner.run("azure", ["account", "show", "--subscription", scope.id])
        user = (acct or {}).get("user") or {}
        principal = user.get("name") or "unknown"
        kind = user.get("type") or "unknown"
        if principal == "unknown":
            return Identity(principal, kind, "unknown", "signed-in principal not reported")
        try:
            roles = runner.run("azure", ["role", "assignment", "list", "--assignee", principal,
                                         "--subscription", scope.id, "--include-inherited", "--include-groups"])
        except CallError as e:
            if e.kind == "not_signed_in":
                raise
            return Identity(principal, kind, "unknown", f"could not list role assignments ({e.kind})")
        for r in _as_list(roles):
            if r.get("roleDefinitionName") in WRITE_ROLES:
                return Identity(principal, kind, "yes", f"{r['roleDefinitionName']} at {r.get('scope', '')}")
        return Identity(principal, kind, "unknown",
                        "no Owner, Contributor or User Access Administrator assignment seen; custom roles not evaluated")

    def sign_in_hint(self, scope=None) -> str:
        return ("Sign in with `az login` (add `--use-device-code` on a headless machine), then pick a subscription "
                "with `az account set --subscription <id>`. Use a dedicated read-only identity if you can.")

    def grant_instructions(self, identity, scope: Scope, missing_permissions: List[str]) -> str:
        who = identity.principal if identity and identity.principal != "unknown" else "<user or app id>"
        return (
            f"Give {who} read-only access on subscription {scope.id}:\n"
            f"  az role assignment create --assignee {who} --role Reader --scope /subscriptions/{scope.id}\n"
            "Key Vault certificates are read from the data plane. On vaults that use Azure RBAC, also grant:\n"
            f"  az role assignment create --assignee {who} --role \"Key Vault Reader\" --scope /subscriptions/{scope.id}\n"
            "On vaults that use access policies, add a policy with only the certificate `list` and `get` permissions.\n"
            "Missing: " + ", ".join(missing_permissions))


ADAPTER = Adapter()
registry.register_adapter(ADAPTER)


# --------------------------------------------------------------------------- Key Vault keys

_SIGN_OPS = {"sign", "verify"}
_ENCRYPT_OPS = {"encrypt", "decrypt", "wrapkey", "unwrapkey"}


def _function_from_ops(ops) -> str:
    """One crypto use per key. Encryption wins whenever the key may encrypt or wrap (that exposure is
    harvest-now-decrypt-later, so it is the urgent one); signature only for sign/verify-only keys.
    No operations reported means encryption, the conservative choice."""
    lowered = {str(o).lower() for o in (ops or [])}
    if lowered & _ENCRYPT_OPS or not lowered & _SIGN_OPS:
        return "encryption"
    return "signature"


def _rg_of(resource_id: str) -> str:
    m = re.search(r"/resourceGroups/([^/]+)/", resource_id, re.I)
    return m.group(1) if m else ""


@registry.collector(
    cloud="azure", name="azure.keyvault_keys", service="keyvault", regional=False,
    operations=[("keyvault", "list"), ("rest",)],
    permissions=["Microsoft.KeyVault/vaults/read", "Microsoft.KeyVault/vaults/keys/read"],
    probe=["keyvault", "list"])
def collect_keyvault_keys(ctx, region):
    assets = []
    for vault in _as_list(ctx.call(["keyvault", "list"])):
        vid = vault.get("id") or ""
        rg = vault.get("resourceGroup") or _rg_of(vid)
        if not vid or not rg:
            continue
        url = f"{ARM}/subscriptions/{ctx.scope.id}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/" \
              f"{vault.get('name', '')}/keys?api-version=2023-07-01"
        try:
            keys = _rest_get(ctx, url)
        except CallError as e:
            if e.kind in ("access_denied", "not_found"):
                ctx.partial("keys not readable in some vaults", "Microsoft.KeyVault/vaults/keys/read")
                continue
            raise
        for k in keys:
            props = k.get("properties") or {}
            kty = props.get("kty")
            if not kty:
                continue
            a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(vault), service="keyvault",
                      resource_type="keyvault_key", name=f"{vault.get('name', '')}/{k.get('name', '')}",
                      native_id=k.get("id") or "", console_url=_portal(k.get("id") or ""),
                      attributes={"vault": vault.get("name", ""), "kty": str(kty)})
            ident = _key_identifier(kty, props.get("keySize"), props.get("curveName"))
            a.crypto.append(CryptoUse(function=_function_from_ops(props.get("keyOps")), kind="azure.keyvault.kty",
                                      identifier=ident, evidence="keys.properties.kty/keySize/curveName"))
            assets.append(a)
    return assets


# --------------------------------------------------------------------------- Key Vault certificates

@registry.collector(
    cloud="azure", name="azure.keyvault_certs", service="keyvault", regional=False,
    operations=[("keyvault", "list"), ("keyvault", "certificate", "list"), ("keyvault", "certificate", "show")],
    permissions=["Microsoft.KeyVault/vaults/read",
                 "Microsoft.KeyVault/vaults/certificates/read (data action; role: Key Vault Reader)"],
    probe=["keyvault", "list"])
def collect_keyvault_certs(ctx, region):
    assets = []
    denied = set()
    for vault in _as_list(ctx.call(["keyvault", "list"])):
        vname = vault.get("name") or ""
        if not vname:
            continue
        try:
            certs = _as_list(ctx.call(["keyvault", "certificate", "list", "--vault-name", vname]))
        except CallError as e:
            if e.kind in ("access_denied", "not_found", "other"):
                denied.add(vname)
                continue
            raise
        for c in certs:
            cname = c.get("name") or ""
            try:
                full = ctx.call(["keyvault", "certificate", "show", "--vault-name", vname, "--name", cname])
            except CallError as e:
                if e.kind in ("access_denied", "not_found", "other"):
                    denied.add(vname)
                    continue
                raise
            kp = ((full or {}).get("policy") or {}).get("keyProperties") or {}
            kty = kp.get("keyType")
            if not kty:
                continue
            native = c.get("id") or (full or {}).get("id") or ""
            a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(vault), service="keyvault",
                      resource_type="keyvault_certificate", name=f"{vname}/{cname}", native_id=native,
                      console_url=_portal(vault.get("id") or ""),
                      attributes={"vault": vname, "key_type": str(kty)})
            a.crypto.append(CryptoUse(function="signature", kind="azure.keyvault.cert_kty",
                                      identifier=_key_identifier(kty, kp.get("keySize"), kp.get("curve")),
                                      evidence="certificate.policy.keyProperties"))
            assets.append(a)
    if denied:
        ctx.partial("certificates not readable in vault(s): " + ", ".join(sorted(denied)),
                    "Key Vault Reader (RBAC vaults) or certificate list/get access policy")
    return assets


# --------------------------------------------------------------------------- Front Door

_KEX_HINTS = ("keyexchange", "kex", "group", "curve")


def _kex_identifier(tls: dict):
    """The domain's TLS key exchange policy as (identifier, source).

    ARM fields (Microsoft.Cdn/profiles/customDomains, AFDDomainHttpsParameters, Microsoft Learn ARM reference):
    `serverTlsGroupPolicy` = Standard | Enhanced | Custom and `serverTlsGroups` (used when Custom).
    "Standard" (the documented default) is returned only when no key that could carry a policy is present;
    a matching key we cannot parse gives "unknown" so it is never reported as hybrid by accident."""
    tls = tls or {}
    policy = tls.get("serverTlsGroupPolicy")
    if isinstance(policy, str) and policy:
        groups = tls.get("serverTlsGroups")
        if policy.lower() == "custom":
            if isinstance(groups, list) and groups and all(isinstance(g, str) for g in groups):
                return "Custom:" + "+".join(groups), "explicit"
            return "unknown", "explicit"
        return policy, "explicit"
    candidates = [k for k in tls if any(h in k.lower().replace("_", "") for h in _KEX_HINTS)]
    if not candidates:
        return "Standard", "default"
    for key in candidates:
        val = tls[key]
        if isinstance(val, str) and val in ("Standard", "Enhanced"):
            return val, "explicit"
        if isinstance(val, dict):
            kind = str(val.get("type") or val.get("policyType") or val.get("name") or "")
            groups = val.get("supportedGroups") or val.get("groups") or []
            if kind.lower() == "custom" and isinstance(groups, list) and groups and all(isinstance(g, str) for g in groups):
                return "Custom:" + "+".join(groups), "explicit"
    return "unknown", "explicit"


@registry.collector(
    cloud="azure", name="azure.frontdoor", service="frontdoor", regional=False,
    operations=[("rest",), ("group", "list")],
    permissions=["Microsoft.Cdn/profiles/read", "Microsoft.Cdn/profiles/customDomains/read",
                 "Microsoft.Cdn/profiles/afdEndpoints/read"],
    probe=["group", "list"])
def collect_frontdoor(ctx, region):
    assets = []
    profiles = _rest_get(ctx, f"{ARM}/subscriptions/{ctx.scope.id}/providers/Microsoft.Cdn/profiles?api-version=2024-02-01")
    for p in profiles:
        sku = str((p.get("sku") or {}).get("name") or "")
        pid = p.get("id") or ""
        if "AzureFrontDoor" not in sku or not pid:  # classic CDN profiles have no AFD domains/endpoints
            continue
        base = f"{ARM}{pid}"
        for d in _rest_get(ctx, f"{base}/customDomains?api-version=2026-10-01"):
            props = d.get("properties") or {}
            tls = props.get("tlsSettings") or {}
            ident, kex_source = _kex_identifier(tls)
            a = Asset(cloud="azure", scope=ctx.scope.id, region="global", service="frontdoor",
                      resource_type="afd_domain", name=str(props.get("hostName") or d.get("name") or ""),
                      native_id=d.get("id") or "", console_url=_portal(pid),
                      attributes={"profile": p.get("name", ""), "sku": sku, "kex_source": kex_source,
                                  "min_tls": str(tls.get("minimumTlsVersion") or "")})
            a.crypto.append(CryptoUse(function="key_exchange", kind="azure.afd.kex_policy",
                                      identifier=ident, evidence="customDomains.properties.tlsSettings"))
            assets.append(a)
        for e in _rest_get(ctx, f"{base}/afdEndpoints?api-version=2024-02-01"):
            eprops = e.get("properties") or {}
            a = Asset(cloud="azure", scope=ctx.scope.id, region="global", service="frontdoor",
                      resource_type="afd_endpoint", name=str(eprops.get("hostName") or e.get("name") or ""),
                      native_id=e.get("id") or "", console_url=_portal(pid),
                      attributes={"profile": p.get("name", ""), "sku": sku, "kex_source": "default"})
            # default *.azurefd.net domains always use the Standard key exchange policy
            a.crypto.append(CryptoUse(function="key_exchange", kind="azure.afd.kex_policy", identifier="Standard",
                                      evidence="default endpoint domain (Microsoft Learn: default Front Door domains always use Standard)"))
            assets.append(a)
    return assets


# --------------------------------------------------------------------------- Application Gateway

def _appgw_identifier(policy: Optional[dict]) -> str:
    policy = policy or {}
    return str(policy.get("policyName") or policy.get("policyType") or "default")


@registry.collector(
    cloud="azure", name="azure.appgw", service="appgw", regional=False,
    operations=[("network", "application-gateway", "list")],
    permissions=["Microsoft.Network/applicationGateways/read"],
    probe=["network", "application-gateway", "list"])
def collect_appgw(ctx, region):
    assets = []
    for gw in _as_list(ctx.call(["network", "application-gateway", "list"])):
        profiles = {}
        for sp in gw.get("sslProfiles") or []:
            if isinstance(sp, dict) and sp.get("id"):
                profiles[sp["id"].lower()] = sp.get("sslPolicy")
        for ln in gw.get("httpListeners") or []:
            if not isinstance(ln, dict) or str(ln.get("protocol", "")).lower() != "https":
                continue
            prof_id = ((ln.get("sslProfile") or {}).get("id") or "").lower()
            policy = profiles.get(prof_id) or gw.get("sslPolicy")
            a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(gw), service="appgw",
                      resource_type="appgw_listener", name=f"{gw.get('name', '')}/{ln.get('name', '')}",
                      native_id=ln.get("id") or "", console_url=_portal(gw.get("id") or ""),
                      attributes={"gateway": gw.get("name", ""),
                                  "min_protocol": str((policy or {}).get("minProtocolVersion") or "")})
            a.crypto.append(CryptoUse(function="key_exchange", kind="azure.appgw.ssl_policy",
                                      identifier=_appgw_identifier(policy), evidence="sslPolicy.policyName/policyType"))
            assets.append(a)
    return assets


# --------------------------------------------------------------------------- App Service

@registry.collector(
    cloud="azure", name="azure.appservice", service="appservice", regional=False,
    operations=[("webapp", "list")], permissions=["Microsoft.Web/sites/read"],
    probe=["webapp", "list"])
def collect_appservice(ctx, region):
    assets = []
    for app in _as_list(ctx.call(["webapp", "list"])):
        cfg = app.get("siteConfig") or {}
        a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(app), service="appservice",
                  resource_type="app_service", name=app.get("name") or "", native_id=app.get("id") or "",
                  console_url=_portal(app.get("id") or ""),
                  attributes={"min_tls": str(cfg.get("minTlsVersion") or "")})
        a.crypto.append(CryptoUse(function="key_exchange", kind="azure.appservice.inbound", identifier="platform",
                                  evidence="provider-managed inbound TLS"))
        assets.append(a)
    return assets


# --------------------------------------------------------------------------- VPN connections

@registry.collector(
    cloud="azure", name="azure.vpngw", service="vpngw", regional=False,
    operations=[("rest",), ("group", "list")], permissions=["Microsoft.Network/connections/read"],
    probe=["group", "list"])
def collect_vpngw(ctx, region):
    assets = []
    denied = False
    for g in _as_list(ctx.call(["group", "list"])):
        rg = g.get("name") or ""
        if not rg:
            continue
        url = (f"{ARM}/subscriptions/{ctx.scope.id}/resourceGroups/{rg}/providers/Microsoft.Network/"
               "connections?api-version=2023-09-01")
        try:
            conns = _rest_get(ctx, url)
        except CallError as e:
            if e.kind in ("access_denied", "not_found"):
                denied = True
                continue
            raise
        for c in conns:
            props = c.get("properties") or {}
            ctype = str(props.get("connectionType") or "")
            if ctype.lower() == "expressroute":
                continue
            groups = sorted({str(p.get("dhGroup")) for p in (props.get("ipsecPolicies") or [])
                             if isinstance(p, dict) and p.get("dhGroup")}) or ["default"]
            a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(c), service="vpngw",
                      resource_type="vpn_connection", name=c.get("name") or "", native_id=c.get("id") or "",
                      console_url=_portal(c.get("id") or ""), attributes={"connection_type": ctype})
            for dh in groups:
                a.crypto.append(CryptoUse(function="key_exchange", kind="azure.vpn.dh", identifier=dh,
                                          evidence="connection.ipsecPolicies[].dhGroup"))
            assets.append(a)
    if denied:
        ctx.partial("VPN connections not readable in some resource groups", "Microsoft.Network/connections/read")
    return assets


# --------------------------------------------------------------------------- VM SSH keys

def _ssh_type(key_material) -> str:
    parts = str(key_material or "").split()
    return parts[0] if parts else ""  # the type prefix only; key material is never kept


@registry.collector(
    cloud="azure", name="azure.vm_ssh", service="compute", regional=False,
    operations=[("vm", "list"), ("sshkey", "list")],
    permissions=["Microsoft.Compute/virtualMachines/read", "Microsoft.Compute/sshPublicKeys/read"],
    probe=["vm", "list"])
def collect_vm_ssh(ctx, region):
    assets = []

    def add(native, name, loc, source, ktype):
        if not ktype:
            return
        a = Asset(cloud="azure", scope=ctx.scope.id, region=loc, service="compute", resource_type="ssh_key",
                  name=name, native_id=native, console_url=_portal(native.split("#")[0]),
                  attributes={"source": source})
        a.crypto.append(CryptoUse(function="signature", kind="azure.ssh.key_type", identifier=ktype,
                                  evidence=source + " public key type"))
        assets.append(a)

    for vm in _as_list(ctx.call(["vm", "list"])):
        keys = ((((vm.get("osProfile") or {}).get("linuxConfiguration") or {}).get("ssh") or {}).get("publicKeys")) or []
        for i, k in enumerate(keys):
            add(f"{vm.get('id', '')}#ssh-key-{i + 1}", vm.get("name") or "", _loc(vm), "vm",
                _ssh_type((k or {}).get("keyData")))
    for sk in _as_list(ctx.call(["sshkey", "list"])):
        add(sk.get("id") or "", sk.get("name") or "", _loc(sk), "sshkey_resource", _ssh_type(sk.get("publicKey")))
    return assets


# --------------------------------------------------------------------------- customer-managed keys

@registry.collector(
    cloud="azure", name="azure.cmk", service="storage", regional=False,
    operations=[("storage", "account", "list"), ("disk-encryption-set", "list")],
    permissions=["Microsoft.Storage/storageAccounts/read", "Microsoft.Compute/diskEncryptionSets/read"],
    probe=["storage", "account", "list"])
def collect_cmk(ctx, region):
    assets = []

    def add(item, rtype, service, attrs):
        a = Asset(cloud="azure", scope=ctx.scope.id, region=_loc(item), service=service, resource_type=rtype,
                  name=item.get("name") or "", native_id=item.get("id") or "",
                  console_url=_portal(item.get("id") or ""), attributes=attrs)
        a.crypto.append(CryptoUse(function="encryption", kind="azure.cmk.wrap", identifier="RSA",
                                  evidence="customer-managed key in Key Vault wraps the data key"))
        assets.append(a)

    for sa in _as_list(ctx.call(["storage", "account", "list"])):
        src = str((sa.get("encryption") or {}).get("keySource") or "")
        if src.lower() == "microsoft.keyvault":
            add(sa, "storage_account", "storage", {"key_source": src})
    for des in _as_list(ctx.call(["disk-encryption-set", "list"])):
        add(des, "disk_encryption_set", "compute", {"encryption_type": str(des.get("encryptionType") or "")})
    return assets
