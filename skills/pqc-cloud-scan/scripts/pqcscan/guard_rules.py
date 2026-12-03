"""Rules for the read-only PreToolUse guard (layer 2 of the read-only design).

check_bash(command, skill_dir) -> (allowed, reason)
check_mcp(tool_name)           -> (allowed, reason)

Safety net, not a hard guarantee: the hard guarantee is a read-only identity.
Whenever a cloud command can't be understood, it is denied.
"""
from __future__ import annotations

import os
import re
import shlex
from typing import List, Optional, Tuple

Decision = Tuple[bool, str]

CLOUD_CLIS = ("aws", "gcloud", "az")
# Other cloud tools: allowed only for the read subcommands in TOOL_READS.
CLOUD_TOOLS = ("gsutil", "bq", "azcopy", "eksctl", "cdk", "sam")
IAC_TOOLS = ("terraform", "tofu", "pulumi", "kubectl", "helm")
NET_TOOLS = ("curl", "wget")
CLOUD_HOSTS = ("amazonaws.com", "googleapis.com", "management.azure.com", "vault.azure.net")
# Instance metadata and container credential endpoints: they hand out credentials and user data.
METADATA_HOSTS = ("169.254.169.254", "fd00:ec2::254", "169.254.170.2", "metadata.google.internal",
                  "metadata.azure.com")
AZ_REST_PREFIX = "https://management.azure.com/"

# Programs that run another command given as an argument, so a cloud CLI behind them can't be checked.
# awk and sed count: awk's system() and sed's `e` command run shell commands.
WRAPPERS = {"bash", "sh", "zsh", "dash", "ksh", "fish", "eval", "exec", "xargs", "watch", "nohup", "timeout",
            "find", "parallel", "awk", "gawk", "mawk", "nawk", "sed", "gsed"}
PREFIXES = {"sudo", "env", "command", "time", "nice", "builtin"}
# Programs that only print or search text, so a cloud name among their arguments is just text.
HARMLESS = {"echo", "printf", "grep", "egrep", "fgrep", "rg", "cat", "ls", "head", "tail", "wc", "less", "more",
            "git", "man", "which", "type", "whereis", "diff", "sort", "uniq", "cut", "tr", "file", "stat", "pwd",
            "cd", "mkdir", "cp", "mv", "touch", "open", "tee", "jq", "test", "true", "false",
            "rm", "rmdir", "chmod", "chown", "ln", "du", "df", "date", "basename", "dirname", "realpath",
            "readlink", "tree", "sleep", "shasum", "sha256sum", "md5", "md5sum", "column", "nl",
            "brew"}  # brew installs a CLI; it can't run one

AWS_READ_PREFIXES = ("describe-", "list-", "get-", "lookup-", "search-")
AWS_FLAG_ONLY = {"--no-cli-pager", "--debug", "--no-paginate", "--no-sign-request", "--no-verify-ssl",
                 "--no-cli-auto-prompt", "--cli-auto-prompt"}

# Reads that return secrets, user data or content: denied even though the verb is a read.
# The first block is the core list. The rest extends it with reads of the same kind.
AWS_DENY = {
    "secretsmanager get-secret-value", "ssm get-parameter", "ssm get-parameters", "ssm get-parameters-by-path",
    "s3api get-object", "lambda get-function", "lambda get-function-configuration",
    "ecs describe-task-definition", "ec2 get-password-data", "ec2 describe-instance-attribute",
    "ec2 get-console-output", "sts get-session-token", "sts assume-role",
    # extensions
    "secretsmanager batch-get-secret-value", "sts get-federation-token", "ec2 get-console-screenshot",
    "ec2 describe-launch-template-versions", "autoscaling describe-launch-configurations",
    "lambda list-functions", "lambda list-versions-by-function", "lambda get-layer-version",
    "elasticbeanstalk describe-configuration-settings", "apigateway get-api-key", "apigateway get-api-keys",
    "dynamodb get-item", "dynamodb batch-get-item", "logs get-log-events", "logs get-log-record",
    "ecr get-login-password", "ecr get-authorization-token", "codeartifact get-authorization-token",
    "eks get-token", "redshift get-cluster-credentials", "glue get-connection", "glue get-connections",
    "sso get-role-credentials", "ssm get-parameter-history", "ec2 get-launch-template-data",
    "lightsail get-instance-access-details",
    # environment variables and basic-auth credentials
    "apprunner describe-service", "amplify list-apps", "amplify get-app", "amplify list-branches",
    "amplify get-branch",
    # client secrets, user data, source, configuration data and job inputs
    "cognito-idp describe-user-pool-client", "ec2 describe-spot-fleet-requests",
    "ec2 describe-spot-instance-requests", "codecommit get-file", "codecommit get-blob", "codecommit get-folder",
    "appconfig get-configuration", "appconfig get-hosted-configuration-version",
    "appconfigdata get-latest-configuration", "lambda get-layer-version-by-arn",
    "ecr get-download-url-for-layer", "cloudformation get-template", "batch describe-job-definitions",
    "glacier get-job-output", "apigateway get-usage-plan-key", "apigateway get-usage-plan-keys",
    "glue get-job", "glue get-jobs", "opsworks describe-apps", "stepfunctions describe-execution",
    "stepfunctions get-execution-history",
}
# Any other read whose name says it returns credentials, secrets or data is denied too.
_AWS_SECRET_OP = re.compile(r"credential|password|token|secret-value|login|api-keys?|private-key|access-details|"
                            r"-records$|query-results|log-events|command-invocation")
AWS_SECRET_OK = {"iam get-account-password-policy", "iam get-login-profile",
                 "iam list-service-specific-credentials", "iam get-credential-report"}

GCLOUD_READ = {"list", "describe", "get-iam-policy", "get-value"}
GCLOUD_WRITE = {
    "create", "delete", "update", "add", "remove", "set", "patch", "import", "export", "ssh", "scp", "start",
    "stop", "reset", "resume", "suspend", "resize", "deploy", "run", "execute", "enable", "disable", "attach",
    "detach", "move", "rotate", "sign", "destroy", "restore", "undelete", "set-iam-policy", "add-iam-policy-binding",
    "remove-iam-policy-binding", "login", "revoke", "activate-service-account", "apply", "submit", "cancel",
    "insert", "replace", "rollback", "reimport", "encrypt", "decrypt", "access", "print-access-token",
}
GCLOUD_DENY = [
    ("secrets", "versions", "access"), ("compute", "instances", "describe"),
    ("compute", "instances", "get-serial-port-output"), ("auth", "print-access-token"),
    # extensions
    ("auth", "print-identity-token"), ("auth", "application-default", "print-access-token"),
    ("compute", "instances", "list"), ("compute", "instance-templates", "describe"),
    ("compute", "instance-templates", "list"), ("compute", "instances", "get-guest-attributes"),
    ("functions", "describe"), ("run", "services", "describe"), ("run", "jobs", "describe"),
    ("app", "versions", "describe"), ("app", "versions", "list"),
    # project metadata (startup scripts); environment variables. (`gcloud run ...` is already denied: "run".)
    ("compute", "project-info", "describe"), ("functions", "list"),
    ("compute", "vpn-tunnels", "describe"), ("compute", "vpn-tunnels", "list"),  # sharedSecretHash
]

AZ_READ = {"list", "show"}
AZ_DENY = [
    ("keyvault", "secret", "show"), ("keyvault", "secret", "download"),
    ("webapp", "config", "appsettings", "list"), ("functionapp", "config", "appsettings", "list"),
    ("storage", "blob", "download"), ("account", "get-access-token"),
    # extensions
    ("storage", "account", "keys", "list"), ("webapp", "config", "connection-string", "list"),
    ("functionapp", "config", "connection-string", "list"), ("acr", "credential", "show"),
    ("keyvault", "backup"), ("vm", "extension", "list"),
    ("containerapp", "secret", "show"), ("containerapp", "secret", "list"),
]
# A command word that is, or ends in, one of these returns key material, secrets or tokens
# (`keys`, `admin-key`, `shared-key`, `list-keys`, `connection-string`, ...). `sshkey` and `keyvault` don't match.
_AZ_SECRET_WORD = re.compile(r"(?:^|-)(?:keys?|secrets?|passwords?|tokens?|credentials?|connection-strings?)$")
# Key Vault key, secret and certificate *metadata* reads are fine; AZ_DENY still blocks secret values.
AZ_SECRET_WORD_OK = (["keyvault", "key"], ["keyvault", "secret"], ["keyvault", "certificate"])
AZ_VAULT_HOSTS = (".vault.azure.net", ".managedhsm.azure.net")

IAC_ALLOWED = {"terraform": [("show",), ("plan",), ("state", "list")],
               "tofu": [("show",), ("plan",), ("state", "list")],
               "kubectl": [("get",), ("describe",)],
               "helm": [("list",), ("status",)],
               "pulumi": []}

# Read subcommands of the other cloud tools (anything else is denied). gsutil also allows `<setting> get`.
TOOL_READS = {
    "gsutil": [("ls",), ("du",), ("stat",), ("version",)],   # not cat or cp: they read object data
    "bq": [("ls",), ("show",), ("get-iam-policy",), ("version",)],  # not head, query or extract
    "azcopy": [("list",), ("jobs", "list"), ("jobs", "show")],
    "eksctl": [("get",), ("info",), ("version",)],
    "cdk": [("ls",), ("list",), ("diff",), ("synth",), ("synthesize",), ("doctor",)],
    "sam": [("list",), ("validate",)],
}

MCP_PROVIDERS = {"aws", "gcp", "gcloud", "azure", "terraform", "kubernetes", "k8s"}
MCP_WRITES = {"create", "delete", "update", "put", "set", "apply", "modify", "attach", "detach", "start", "stop",
              "terminate", "run", "deploy", "write", "remove",
              # generic executors (for example a `call_aws` tool) can run any write
              "call", "execute", "exec", "invoke"}

_TOOL_NAMES = r"aws|gcloud|az|gsutil|bq|azcopy|eksctl|cdk|sam|awscli|terraform|tofu|pulumi|kubectl|helm"
# Case-insensitive, with Windows shims: on a case-insensitive file system `AWS` runs aws.
_MENTION = re.compile(r"(?<![\w.-])(%s)(?:\.(?:exe|cmd|bat))?(?![\w.-])" % _TOOL_NAMES, re.IGNORECASE)
# Other spellings of the CLIs, and the cloud SDKs: a command naming one can call a cloud without the CLI.
_ALT_MENTION = re.compile(
    r"aws-cli|aws-cdk|aws-sdk|aws-vault|boto3|botocore|aiobotocore|awswrangler|google[._-]cloud|googleapiclient|"
    r"azure[._-](?:mgmt|identity|cli|storage|keyvault)|@azure/|pulumi[_-](?:aws|gcp|azure)", re.IGNORECASE)
# Local credential stores of the cloud CLIs and kubectl.
_CRED_PATHS = re.compile(
    r"\.aws[/\\](?:credentials|sso[/\\]cache|cli[/\\]cache)|"
    r"gcloud[/\\](?:credentials\.db|access_tokens\.db|application_default_credentials\.json|legacy_credentials)|"
    r"\.azure[/\\](?:msal_token_cache|accessTokens|service_principal_entries|msal_http_cache)|"
    r"\.kube[/\\]config", re.IGNORECASE)
_ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Splices that hide a tool name from a text match: backslash-newline, and empty quotes inside a word (a""ws).
_SPLICE = re.compile(r"\\\n|[A-Za-z0-9_](?:\"\"|'')|(?:\"\"|'')[A-Za-z0-9_]")
_NAMES = set(CLOUD_CLIS) | set(CLOUD_TOOLS) | set(IAC_TOOLS)
_SHIM = re.compile(r"\.(exe|cmd|bat)$", re.IGNORECASE)
_PYTHON = re.compile(r"python[0-9.]*")
# `python3 <path>/pqc-cloud-scan/scripts/scan.py`: another installed copy of this skill's scanner.
_ANY_SCANNER = re.compile(r"""^\s*python3?(?:\.exe)?\s+(?:"([^"]+)"|'([^']+)'|([^\s"'\\]+))(?=\s|$)""")
_SCANNER_TAIL = re.compile(r"(?:^|[/\\])pqc-cloud-scan[/\\]scripts[/\\]scan\.py$")


def _deny(reason: str) -> Decision:
    return False, reason


def _mentions(text: str) -> bool:
    return bool(_MENTION.search(text) or _ALT_MENTION.search(text))


def check_file_access(text: str) -> Decision:
    """For Read, Grep and Glob calls (and Bash): the cloud CLIs' local credential stores are off limits."""
    if _CRED_PATHS.search(text or ""):
        return _deny("this would read a local credential store of a cloud CLI or kubectl")
    return True, ""


def has_chain(command: str) -> bool:
    """True when the command chains or substitutes: ; && || | & newline ` $( <( >( outside single quotes
    (backticks and $( also count inside double quotes, where the shell still runs them)."""
    single = double = False
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if single:
            if c == "'":
                single = False
        elif c == "\\":
            i += 1
        elif double:
            if c == '"':
                double = False
            elif c == "`" or (c == "$" and command[i + 1:i + 2] == "("):
                return True
        elif c == "'":
            single = True
        elif c == '"':
            double = True
        elif c in ";|`\n":
            return True
        elif c == "$" and command[i + 1:i + 2] == "(":
            return True
        elif c in "<>" and command[i + 1:i + 2] == "(":
            return True
        elif c == "&":
            prev, nxt = command[i - 1:i] if i else "", command[i + 1:i + 2]
            if prev not in (">", "<") and nxt != ">":
                return True
        i += 1
    return False


def _is_installed_scanner(command: str) -> bool:
    """True for `python3 <any path>/pqc-cloud-scan/scripts/scan.py ...` when that file exists, so a
    second installed copy of the skill (plugin and ~/.claude/skills, say) can still run its scanner."""
    m = _ANY_SCANNER.match(command)
    if not m:
        return False
    path = next(g for g in m.groups() if g)
    if not _SCANNER_TAIL.search(path):
        return False
    if m.group(3) and path.startswith("~"):
        path = os.path.expanduser(path)
    return os.path.isfile(path)


def _scanner_re(skill_dir: str) -> "re.Pattern[str]":
    d = re.escape(skill_dir.rstrip("/\\")).replace("\\\\", "[/\\\\]").replace("/", "[/\\\\]")
    path = r"(?:%s|\$\{CLAUDE_SKILL_DIR\}|\$CLAUDE_SKILL_DIR)[/\\]scripts[/\\]scan\.py" % d
    return re.compile(r"^\s*python3?(?:\.exe)?\s+([\"']?)%s\1(?:\s|$)" % path)


def _program(tokens: List[str]) -> Tuple[Optional[str], int]:
    """Index and basename of the program, skipping env assignments and sudo-style prefixes."""
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if _ENV_ASSIGN.match(t) or t in PREFIXES or (t.startswith("-") and i and tokens[i - 1] in PREFIXES):
            i += 1
            continue
        t = t.lstrip("({!")  # subshell, group and negation prefixes
        if not t:
            i += 1
            continue
        return _norm(t.replace("\\", "/").rsplit("/", 1)[-1]), i
    return None, 0


def _norm(name: str) -> str:
    """Program name as the guard compares it: lower case, without a Windows .exe/.cmd/.bat suffix."""
    return _SHIM.sub("", name).lower()


def _base(token: str) -> str:
    return _norm(token.lstrip("({!`$").replace("\\", "/").rsplit("/", 1)[-1].rstrip(")}"))


def _aws_positionals(args: List[str], limit: int = 2) -> List[str]:
    out, i = [], 0
    while i < len(args) and len(out) < limit:
        t = args[i]
        if t.startswith("--"):
            if "=" not in t and t not in AWS_FLAG_ONLY:
                i += 1
        elif not t.startswith("-"):
            out.append(t)
        i += 1
    return out


def _leading_words(args: List[str]) -> List[str]:
    words = []
    for t in args:
        if t.startswith("-"):
            break
        words.append(t)
    return words


def _contains_run(path: List[str], pattern: Tuple[str, ...]) -> bool:
    n = len(pattern)
    return any(tuple(path[i:i + n]) == pattern for i in range(len(path) - n + 1))


def _check_aws(args: List[str]) -> Decision:
    pos = _aws_positionals(args)
    if len(pos) < 2:
        return _deny("aws command without a service and operation can't be checked")
    service, op = pos
    if "--debug" in args:
        return _deny("`aws --debug` prints request headers, including session tokens")
    if f"{service} {op}" in AWS_DENY:
        return _deny(f"`aws {service} {op}` can return secrets or data")
    if _AWS_SECRET_OP.search(op) and f"{service} {op}" not in AWS_SECRET_OK:
        return _deny(f"`aws {service} {op}` looks like it returns credentials, secrets or data")
    if service == "s3" and op == "ls":
        return True, ""
    if op.startswith(AWS_READ_PREFIXES):
        return True, ""
    return _deny(f"`aws {service} {op}` is not a read operation (allowed: describe-, list-, get-, lookup-, search-, s3 ls)")


def _check_gcloud(args: List[str]) -> Decision:
    if not args or args[0].startswith("-"):
        return _deny("put gcloud flags after the command (e.g. `gcloud compute ssl-policies list --project p`)")
    low = [a.lower() for a in args]
    if any(a.startswith(("--log-http", "--no-log-http-redact")) for a in low) or "--verbosity=debug" in low or \
            any(a == "--verbosity" and low[i + 1:i + 2] == ["debug"] for i, a in enumerate(low)):
        return _deny("gcloud HTTP or debug logging can print access tokens")
    words = [w for w in _leading_words(args) if w not in ("alpha", "beta")]
    if words[:1] == ["auth"] and words[1:2] != ["list"]:
        return _deny("`gcloud auth ...` other than `auth list` can print or change credentials")
    bad = [w for w in words if w in GCLOUD_WRITE]
    if bad:
        return _deny(f"`gcloud ... {bad[0]}` could change your cloud or return secrets")
    verb = next((i for i, w in enumerate(words) if w in GCLOUD_READ), None)
    if verb is None:
        return _deny("gcloud command is not a list/describe/get-iam-policy/get-value read")
    path = words[:verb + 1]
    for pattern in GCLOUD_DENY:
        if _contains_run(path, pattern):
            return _deny(f"`gcloud {' '.join(pattern)}` can return secrets, scripts or data")
    return True, ""


def _check_az(args: List[str]) -> Decision:
    if not args or args[0].startswith("-"):
        return _deny("put az flags after the command (e.g. `az keyvault list --subscription s`)")
    if "--debug" in args:
        return _deny("`az --debug` logging can print tokens and request bodies")
    words = _leading_words(args)
    if words and words[0] == "rest":
        if any(h in a.lower() for a in args for h in AZ_VAULT_HOSTS):
            return _deny("`az rest` to a Key Vault data-plane host can return secrets")
        urls = [args[i + 1] for i, a in enumerate(args) if a in ("--url", "--uri", "-u") and i + 1 < len(args)]
        urls += [a.split("=", 1)[1] for a in args if a.startswith(("--url=", "--uri="))]
        if not urls or any(not u.startswith(AZ_REST_PREFIX) for u in urls):
            return _deny(f"`az rest` is allowed only for full {AZ_REST_PREFIX} URLs")
        if any("userdata" in u.lower() for u in urls):
            return _deny("`az rest` with userData returns VM startup data")
        method = None
        for i, a in enumerate(args):
            if a in ("--method", "-m") and i + 1 < len(args):
                method = args[i + 1]
            elif a.startswith("--method="):
                method = a.split("=", 1)[1]
        if method is not None and method.lower() != "get":
            return _deny(f"`az rest --method {method}` is not a read")
        return True, ""
    if not words or words[-1] not in AZ_READ:
        return _deny("az command is not a list/show read")
    for pattern in AZ_DENY:
        if _contains_run(words, pattern):
            return _deny(f"`az {' '.join(pattern)}` can return secrets, settings or data")
    if words[:2] not in AZ_SECRET_WORD_OK and any(_AZ_SECRET_WORD.search(w) for w in words):
        return _deny("this az read returns keys, secrets or credentials")
    return True, ""


def _check_iac(tool: str, args: List[str]) -> Decision:
    if args and args[0].startswith("-") and "=" not in args[0]:
        return _deny(f"put {tool} flags after the subcommand so it can be checked")
    words = [a for a in args if not a.startswith("-")]
    for allowed in IAC_ALLOWED.get(tool, []):
        if tuple(words[:len(allowed)]) == allowed:
            # resource lists and full names: `get cm,secret`, `get secrets.v1`, `get secret/name`
            # every argument counts, flag values too: `get cm,secret`, `get secrets.v1`, `--raw=/api/v1/secrets`
            if tool == "kubectl" and any(part.lower() in ("secret", "secrets")
                                         for a in args[1:] for part in re.split(r"[,./=]", a.lstrip("-"))):
                return _deny("`kubectl get secrets` returns secret values")
            if tool in ("terraform", "tofu") and allowed == ("show",) and \
                    any(a.lstrip("-").lower() == "json" for a in args):
                return _deny(f"`{tool} show -json` prints sensitive values in plain text")
            return True, ""
    return _deny(f"`{tool} {' '.join(words[:2])}` could change infrastructure "
                 f"(allowed: terraform show|plan|state list, kubectl get|describe, helm list|status)")


def _check_tool(tool: str, args: List[str]) -> Decision:
    """gsutil, bq, azcopy, eksctl, cdk, sam: read subcommands only."""
    if args[:1] in (["--version"], ["--help"], ["-h"]):
        return True, ""
    rest = list(args)
    while tool == "bq" and rest and rest[0].startswith("--") and "=" in rest[0]:
        rest.pop(0)  # bq global flags such as --project_id=p
    if not rest or rest[0].startswith("-"):
        return _deny(f"put {tool} flags after the subcommand so it can be checked")
    words = _leading_words(rest)
    if tool == "gsutil" and len(words) >= 2 and words[1] == "get":  # gsutil iam|acl|versioning|... get
        return True, ""
    for allowed in TOOL_READS[tool]:
        if tuple(words[:len(allowed)]) == allowed:
            return True, ""
    return _deny(f"`{tool} {' '.join(words[:2])}` is not a read "
                 f"(allowed: {', '.join(' '.join(a) for a in TOOL_READS[tool])})")


def _python_module(args: List[str]) -> Optional[Tuple[str, List[str]]]:
    """(module, its args) for `python -m module ...`, else None."""
    for i, a in enumerate(args):
        if a == "-m" and i + 1 < len(args):
            return args[i + 1], args[i + 2:]
        if not a.startswith("-"):
            return None
    return None


def _check_net(command: str) -> Optional[Decision]:
    low = command.lower()
    for host in CLOUD_HOSTS:
        if re.search(r"(?<![a-z0-9-])[a-z0-9.-]*%s(?![a-z0-9-])" % re.escape(host), low):
            return _deny(f"curl/wget to a cloud endpoint ({host}) is not allowed")
    for host in METADATA_HOSTS:
        if re.search(r"(?<![a-z0-9-])[a-z0-9.-]*%s(?![a-z0-9-])" % re.escape(host), low):
            return _deny(f"curl/wget to an instance metadata endpoint ({host}) can return credentials")
    if re.search(r"://metadata(?![\w.-])|computemetadata/", low):  # GCE's short host name
        return _deny("curl/wget to the instance metadata server can return credentials")
    return None


def check_bash(command: str, skill_dir: str) -> Decision:
    chained = has_chain(command)
    if not chained and (_scanner_re(skill_dir).match(command) or _is_installed_scanner(command)):
        return True, ""

    denied = check_file_access(command)
    if not denied[0]:
        return denied

    if re.search(r"(?<![\w.-])(curl|wget)(?![\w.-])", command):
        denied = _check_net(command)
        if denied:
            return denied

    if _SPLICE.search(command):
        return _deny("quote or line-continuation splices can hide a cloud command, so this can't be checked")
    try:
        tokens = shlex.split(command)
    except ValueError:
        tokens = None
    if tokens is not None:
        mentioned = _mentions(command) or any(_base(t) in _NAMES for t in tokens)
    else:
        mentioned = _mentions(command)
    if not mentioned:
        return True, ""
    if chained:
        return _deny("cloud CLI and infrastructure tools can't be chained, piped or substituted into other commands; "
                     "run one read command at a time")
    if tokens is None:
        return _deny("could not parse this cloud command")
    prog, idx = _program(tokens)
    args = tokens[idx + 1:] if prog is not None else []
    if prog and _PYTHON.fullmatch(prog):
        module = _python_module(args)
        if module and module[0] == "awscli":  # `python3 -m awscli` is the AWS CLI
            prog, args = "aws", module[1]
    if prog in CLOUD_CLIS:
        return {"aws": _check_aws, "gcloud": _check_gcloud, "az": _check_az}[prog](args)
    if prog in CLOUD_TOOLS:
        return _check_tool(prog, args)
    if prog in IAC_TOOLS:
        return _check_iac(prog, args)
    rest = tokens[idx + 1:] if prog is not None else tokens
    runs_other = prog in WRAPPERS or "-exec" in rest or "-c" in rest or "-e" in rest
    if runs_other and any(_mentions(t) for t in rest):
        return _deny(f"`{prog}` would run a cloud or infrastructure command that can't be checked")
    # The command names a cloud tool or SDK somewhere (a quoted command for ssh, a container image, an SDK
    # one-liner, a wrapper such as aws-vault or npx). Only programs that just print or handle local files pass.
    if prog not in HARMLESS:
        return _deny(f"`{prog}` is not a cloud CLI but the command names a cloud tool or SDK, so it can't be "
                     f"checked; run cloud reads directly, one at a time")
    return True, ""


def _words(text: str) -> List[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text).lower()
    return [w for w in re.split(r"[^a-z0-9]+", spaced) if w]


def check_mcp(tool_name: str) -> Decision:
    """mcp__<server>__<tool>: a server whose name has a cloud or infrastructure word (whole words only,
    so `google_calendar` or `myawsome` don't count) may not run a tool whose name has a write word."""
    if not tool_name.startswith("mcp__"):
        return True, ""
    server, _, tool = tool_name[len("mcp__"):].partition("__")
    if not MCP_PROVIDERS.intersection(_words(server)):
        return True, ""
    hit = next((w for w in _words(tool) if w in MCP_WRITES), None)
    if hit:
        return _deny(f"MCP tool `{tool_name}` looks like a cloud write ({hit})")
    return True, ""
