"""The only place the scanner runs cloud CLIs. Every call is checked against the
registry's read-only allowlist before a process is started."""
from __future__ import annotations

import json
import os
import subprocess
from typing import Dict, List, Optional

from . import registry
from .errors import CallError, NotAllowed

CLI = {"aws": "aws", "gcp": "gcloud", "azure": "az"}
OUTPUT_FLAGS = {
    "aws": ["--output", "json"],
    "gcp": ["--format=json", "--quiet"],
    "azure": ["-o", "json"],
}
SAFE_ENV = {
    "AWS_PAGER": "",
    "AWS_RETRY_MODE": "adaptive",
    "AWS_MAX_ATTEMPTS": "8",
    "CLOUDSDK_CORE_DISABLE_PROMPTS": "1",
    "AZURE_EXTENSION_USE_DYNAMIC_INSTALL": "no",
    "AZURE_CORE_NO_COLOR": "1",
    "AZURE_CORE_ONLY_SHOW_ERRORS": "1",
}
AZURE_REST_PREFIX = "https://management.azure.com/"

# Ordered (kind, needles) per cloud; first match wins.
_ERROR_PATTERNS = {
    "aws": [
        # "... with an explicit deny in a service control policy" (also resource control policies, and
        # "because no service control policy allows ..."): an organization policy, not a missing grant.
        ("blocked_by_policy", ("service control policy", "resource control policy")),
        ("not_signed_in", ("unable to locate credentials", "expiredtoken", "the sso session", "token has expired",
                           "unrecognizedclientexception", "invalidclienttokenid", "the config profile",
                           "error loading sso token", "sso token")),
        ("access_denied", ("accessdenied", "unauthorizedoperation", "is not authorized to perform",
                           "authorizationerror", "authorizationexception", "not authorized")),
        # The endpoint did not answer: the service isn't offered in this region, or the network is down.
        # The engine tells the two apart, so a network failure is never recorded as "nothing here".
        ("unreachable", ("could not connect to the endpoint url", "connect timeout on endpoint url",
                         "read timeout on endpoint url", "connection was closed before", "ssl validation failed",
                         "failed to connect to proxy", "name or service not known", "nodename nor servname",
                         "temporary failure in name resolution", "network is unreachable")),
        ("not_enabled", ("optinrequired", "subscriptionrequiredexception", "is not supported in this region",
                         "invalidaction", "unknownoperationexception")),
        ("throttled", ("throttl", "toomanyrequests", "rate exceeded")),
        ("not_found", ("notfound", "does not exist", "resourcenotfound", "nosuch")),
    ],
    "gcp": [
        ("not_signed_in", ("you do not currently have an active account", "reauthentication", "reauth",
                           "gcloud auth login", "invalid_grant", "refresh token has expired")),
        ("not_enabled", ("has not been used in project", "service_disabled", "it is disabled",
                         "api not enabled", "is not enabled for", "billing account")),
        ("access_denied", ("permission_denied", "does not have", "permission denied", "forbidden",
                           "required '", "403")),
        ("throttled", ("rate_limit_exceeded", "quota exceeded", "429")),
        ("not_found", ("not_found", "was not found", "404")),
    ],
    "azure": [
        ("not_signed_in", ("az login", "aadsts", "no subscription found", "please run 'az login'",
                           "the refresh token has expired", "interactive authentication is needed")),
        ("access_denied", ("authorizationfailed", "forbidden", "does not have authorization",
                           "caller is not authorized", "forbiddenbyrbac", "forbiddenbypolicy",
                           "insufficient privileges", "accessdenied")),
        ("not_enabled", ("missingsubscriptionregistration", "is not registered", "noregisteredproviderfound")),
        ("throttled", ("toomanyrequests", "throttl")),
        ("not_found", ("resourcenotfound", "resourcegroupnotfound", "not found")),
    ],
}


def output_flags(cloud: str, argv: List[str]) -> List[str]:
    """JSON output flags for the call. A gcloud call that brings its own --format (a projection that
    keeps secrets out of the output) keeps it: only --quiet is added."""
    if cloud == "gcp" and any(a == "--format" or a.startswith("--format=") for a in argv):
        return ["--quiet"]
    return list(OUTPUT_FLAGS[cloud])


def classify_error(cloud: str, stderr: str) -> str:
    text = (stderr or "").lower()
    for kind, needles in _ERROR_PATTERNS.get(cloud, []):
        if any(n in text for n in needles):
            return kind
    return "other"


def _check_azure_rest(argv: List[str]) -> None:
    method, url = None, None
    for i, tok in enumerate(argv):
        if tok in ("--method", "-m") and i + 1 < len(argv):
            method = argv[i + 1].lower()
        elif tok in ("--url", "--uri", "-u") and i + 1 < len(argv):
            url = argv[i + 1]
    if method != "get" or not url or not url.startswith(AZURE_REST_PREFIX):
        raise NotAllowed("az rest is allowed only as GET on https://management.azure.com/")


def check_allowed(cloud: str, argv: List[str]) -> None:
    if cloud not in CLI:
        raise NotAllowed(f"unknown cloud {cloud!r}")
    if not registry.is_allowed(cloud, argv):
        raise NotAllowed(f"{CLI[cloud]} {' '.join(argv[:4])} is not a declared read operation")
    if cloud == "azure" and registry.leading_tokens(argv)[:1] == ("rest",):
        _check_azure_rest(argv)


class Runner:
    def __init__(self, timeout: int = 120, extra_env: Optional[Dict[str, str]] = None):
        self.timeout = timeout
        self.extra_env = dict(extra_env or {})

    def env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env.update(SAFE_ENV)
        env.update(self.extra_env)
        return env

    def run(self, cloud: str, argv: List[str]) -> object:
        check_allowed(cloud, argv)
        cmd = [CLI[cloud]] + list(argv) + output_flags(cloud, argv)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout,
                                  env=self.env(), stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            raise CallError("timeout", f"{CLI[cloud]} {' '.join(argv[:3])} timed out after {self.timeout}s")
        except FileNotFoundError:
            raise CallError("other", f"{CLI[cloud]} is not installed")
        if proc.returncode != 0:
            raise CallError(classify_error(cloud, proc.stderr), (proc.stderr or "").strip()[:2000])
        out = (proc.stdout or "").strip()
        if not out:
            return None
        try:
            return json.loads(out)
        except ValueError:
            return out
