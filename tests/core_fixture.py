"""A tiny fake cloud used by the engine, aggregate, render and CLI tests."""
from __future__ import annotations

from tests.helpers import FakeAdapter
from pqcscan import registry
from pqcscan.model import Asset, CryptoUse

SRC = [{"url": "https://docs.example/official", "verified": "2026-12-03"}]
RULES = {"aws": {"cloud": "aws", "rules_version": "t", "algorithms": [
    {"kind": "t.policy", "pattern": "-PQ-", "family": "ECDHE+ML-KEM", "status": "hybrid", "sources": SRC},
    {"kind": "t.policy", "pattern": ".", "family": "ECDHE", "status": "vulnerable"},
    {"kind": "t.cert", "pattern": "^RSA_(\\d+)$", "family": "RSA", "status": "vulnerable"},
], "rules": [
    {"id": "t-lb", "title": "Load balancers use classical key exchange", "resource_type": "lb", "function": "key_exchange",
     "status": ["vulnerable"], "category": "key_exchange", "fix_status": "fix_available",
     "fix": {"steps": ["switch policy"], "command": "aws elbv2 modify-listener --listener-arn {native_id}", "docs_url": "https://docs.example/lb"},
     "difficulty": "Easy", "time_hours": {"base": [1, 2], "per_item": [0.5, 1]},
     "outage": {"level": "Low", "reason": "classical fallback"}, "sources": SRC},
    {"id": "t-cert", "title": "Certificates use RSA", "resource_type": "cert", "function": "signature",
     "status": ["vulnerable"], "category": "certificates", "fix_status": "no_fix_yet",
     "fix": {"steps": ["wait"], "command": "", "docs_url": ""}, "difficulty": "Hard",
     "time_hours": {"base": [0, 0], "per_item": [0, 0]}, "outage": {"level": "", "reason": ""}, "sources": SRC},
]}}


def lb(name, policy):
    a = Asset(cloud="aws", scope="123", region="r1", service="elbv2", resource_type="lb", name=name,
              native_id=f"arn:lb/{name}", console_url=f"https://console.example/{name}")
    a.crypto.append(CryptoUse(function="key_exchange", kind="t.policy", identifier=policy, evidence="SslPolicy"))
    return a


def cert(name):
    a = Asset(cloud="aws", scope="123", region="r1", service="acm", resource_type="cert", name=name,
              native_id=f"arn:cert/{name}", used_by=["arn:lb/web"])
    a.crypto.append(CryptoUse(function="signature", kind="t.cert", identifier="RSA_2048", evidence="KeyAlgorithm"))
    return a


def install(can_write="no", lb_error=None, cert_error=None):
    """Register a fake aws adapter plus two collectors. Call inside registry.isolated()."""
    registry.clear()
    registry.register_adapter(FakeAdapter("aws", can_write=can_write, ops=[("sts", "get-caller-identity")]))

    @registry.collector(cloud="aws", name="aws.lb", service="elbv2", regional=True,
                        operations=[("elbv2", "describe-listeners")], permissions=["elasticloadbalancing:DescribeListeners"],
                        probe=["elbv2", "describe-listeners"])
    def _lb(ctx, region):
        ctx.call(["elbv2", "describe-listeners"], region)
        found = [lb("web", "ELBSecurityPolicy-2016-08"), lb("api", "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"),
                 lb("old", "ELBSecurityPolicy-TLS-1-0-2015-04")]
        for a in found:
            a.scope = ctx.scope.id
        return found

    @registry.collector(cloud="aws", name="aws.cert", service="acm", regional=True,
                        operations=[("acm", "list-certificates")], permissions=["acm:ListCertificates"],
                        probe=["acm", "list-certificates"])
    def _cert(ctx, region):
        ctx.call(["acm", "list-certificates"], region)
        found = [cert("example.com")]
        found[0].scope = ctx.scope.id
        return found

    responses = {"aws elbv2 describe-listeners": {}, "aws acm list-certificates": {}}
    errors = {}
    if lb_error:
        errors["aws elbv2 describe-listeners"] = lb_error
    if cert_error:
        errors["aws acm list-certificates"] = cert_error
    return responses, errors
