#!/usr/bin/env python3
"""pqc-cloud-scan: read-only inventory of pre-quantum cryptography in AWS, GCP and Azure.

Commands:
  list                      what your credentials can reach
  permissions --cloud X     the read permissions the scan needs
  preflight [scope flags]   the access check on its own
  scan --mode summary|verbose [scope flags]
  plan [scope flags]        one scan command per account, project or subscription, plus the combine command
  combine DIR               one summary (and report) from the results of several scans

Exit codes: 0 ok · 2 usage · 3 missing read access · 4 identity can write · 5 not signed in
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import shlex
import sys
from pathlib import Path
from typing import List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pqcscan import __version__, data, registry  # noqa: E402
from pqcscan.aggregate import summarize  # noqa: E402
from pqcscan.engine import ScanResult, run_scan  # noqa: E402
from pqcscan.errors import CallError  # noqa: E402
from pqcscan.model import CLOUD_LABELS, CLOUDS, Asset, Coverage, CryptoUse, Finding  # noqa: E402
from pqcscan.preflight import Scope, run_preflight  # noqa: E402
from pqcscan.render import render_report, render_summary  # noqa: E402
from pqcscan.runner import Runner  # noqa: E402

EXIT_OK, EXIT_USAGE, EXIT_MISSING, EXIT_CAN_WRITE, EXIT_NOT_SIGNED_IN = 0, 2, 3, 4, 5


def runner_env(args) -> dict:
    """Sign-in options passed to the cloud CLIs as environment, so every call (the adapter's
    and the collectors') uses them. Credentials themselves are never passed on the command line."""
    env = {}
    if getattr(args, "gcp_impersonate", None):
        # A comma-separated list is a delegation chain: the last account is the one that acts.
        env["CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT"] = args.gcp_impersonate
    if getattr(args, "gcp_access_token_file", None):
        env["CLOUDSDK_AUTH_ACCESS_TOKEN_FILE"] = args.gcp_access_token_file
    return env


def make_runner(args=None) -> Runner:
    return Runner(extra_env=runner_env(args) if args is not None else None)


def _add_sign_in_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--gcp-impersonate", metavar="SA[,SA...]",
                   help="impersonate this service account (a comma-separated list is a delegation chain)")
    p.add_argument("--gcp-access-token-file", metavar="PATH",
                   help="use the access token in this file for gcloud (never paste tokens into a chat)")


def _positive_int(value: str) -> int:
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not a whole number")
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def _split_clouds(value: str) -> List[str]:
    return [c.strip() for c in value.split(",") if c.strip()]


def _add_scope_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--clouds", help="comma-separated: aws,gcp,azure (default: every cloud whose CLI is installed "
                                    "and signed in)")
    p.add_argument("--aws-profile", action="append", default=[],
                   help="AWS CLI profile to scan, one account each (repeatable)")
    p.add_argument("--aws-all-profiles", action="store_true",
                   help="every AWS CLI profile that is signed in (each account once)")
    p.add_argument("--aws-region", action="append", default=[], help="limit AWS regions (repeatable)")
    p.add_argument("--gcp-project", action="append", default=[], help="GCP project ID (repeatable)")
    p.add_argument("--gcp-all-projects", action="store_true", help="every GCP project you can see")
    _add_sign_in_flags(p)
    p.add_argument("--azure-subscription", action="append", default=[], help="Azure subscription ID (repeatable)")
    p.add_argument("--azure-all-subscriptions", action="store_true", help="every Azure subscription you can see")
    p.add_argument("--allow-write-identity", action="store_true",
                   help="continue even though the identity could write (the scan itself stays read-only)")
    p.add_argument("--continue-without-permissions", action="store_true",
                   help="skip checks whose read permission is missing; they are reported as not checked")


def parse_args(argv: List[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog="scan.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command")
    lp = sub.add_parser("list", help="list what your credentials can reach")
    lp.add_argument("--clouds")
    lp.add_argument("--json", action="store_true")
    _add_sign_in_flags(lp)
    pp = sub.add_parser("permissions", help="print the read permissions the scan needs")
    pp.add_argument("--cloud", required=True, choices=list(CLOUDS))
    fp = sub.add_parser("preflight", help="run the access check only")
    _add_scope_flags(fp)
    sp = sub.add_parser("scan", help="run the scan")
    _add_scope_flags(sp)
    sp.add_argument("--mode", choices=["summary", "verbose"], default="summary")
    sp.add_argument("--out", help="output folder (default ./pqc-scan-results/<timestamp>)")
    sp.add_argument("--max-workers", type=_positive_int, default=8, metavar="N",
                    help="collector calls run in parallel (default 8)")
    pl = sub.add_parser("plan", help="print one scan command per account, project or subscription")
    _add_scope_flags(pl)
    pl.add_argument("--mode", choices=["summary", "verbose"], default="summary")
    pl.add_argument("--out", help="run folder (default ./pqc-scan-results/<timestamp>)")
    cp = sub.add_parser("combine", help="combine the results of several scans into one summary")
    cp.add_argument("dirs", nargs="+", metavar="DIR", help="a run folder made by `plan`, or result folders")
    cp.add_argument("--mode", choices=["summary", "verbose"], default="summary")
    cp.add_argument("--out", help="output folder (default <first DIR>/combined)")
    args = ap.parse_args(argv)
    if not args.command:
        ap.print_help()
        sys.exit(EXIT_USAGE)
    if getattr(args, "clouds", None) is not None:
        chosen = _split_clouds(args.clouds)
        bad = [c for c in chosen if c not in CLOUDS]
        if bad or not chosen:
            parser = {"list": lp, "preflight": fp, "scan": sp, "plan": pl}[args.command]
            parser.error(f"--clouds: unknown cloud(s) {', '.join(bad) or repr(args.clouds)} "
                         f"(choose from {', '.join(CLOUDS)})")  # exits 2
    return args


def selected_clouds(clouds_arg: Optional[str]) -> List[str]:
    """The clouds in --clouds (validated in parse_args), else every cloud whose CLI is installed."""
    if clouds_arg:
        return [c for c in _split_clouds(clouds_arg) if c in CLOUDS]
    return [a.name for a in registry.adapters() if a.available()]


def _named_clouds(args) -> List[str]:
    named = []
    if args.aws_profile or args.aws_all_profiles or args.aws_region:
        named.append("aws")
    if args.gcp_project or args.gcp_all_projects:
        named.append("gcp")
    if args.azure_subscription or args.azure_all_subscriptions:
        named.append("azure")
    return named


def nothing_named(args) -> bool:
    """True when the user named no cloud: no --clouds and no scope flag. Then clouds that aren't
    set up (CLI missing or not signed in) are skipped instead of stopping the run."""
    return not args.clouds and not _named_clouds(args)


def requested_clouds(args) -> List[str]:
    """--clouds wins. Otherwise, naming a scope for a cloud (e.g. --aws-profile) limits the
    scan to the clouds you named. With neither, every cloud whose CLI is installed."""
    if args.clouds:
        return selected_clouds(args.clouds)
    return _named_clouds(args) or selected_clouds(None)


_HINT_KINDS = ("not_signed_in", "no_scope")


def aws_all_profiles(ad, runner) -> Tuple[list, list]:
    """Every configured AWS profile that is signed in, each account once. Returns (scopes, skipped):
    a profile whose sign-in expired, or that reaches an account another profile already covers, is
    skipped and named."""
    scopes, skipped, seen = [], [], {}
    for s in ad.list_scopes(runner):
        if s.status:
            skipped.append({"cloud": "aws", "scope": s.label, "kind": "not_signed_in", "why": s.status,
                            "message": "this profile is not part of the scan", "hint": ad.sign_in_hint(s)})
        elif s.id in seen:
            skipped.append({"cloud": "aws", "scope": s.label, "kind": "duplicate", "why": "same account",
                            "message": f"account {s.id} is already scanned through profile {seen[s.id]}",
                            "hint": ""})
        else:
            seen[s.id] = s.profile or "default"
            scopes.append(s)
    return scopes, skipped


def build_scopes(args, runner, auto: bool = False) -> Tuple[list, list, list]:
    """Returns (scopes, failures, skipped). A cloud that can't start is a failure (the run stops)
    when it was named, and is skipped when nothing was named (auto)."""
    scopes, failures, skipped = [], [], []
    if auto:
        for ad in registry.adapters():
            if not ad.available():
                skipped.append({"cloud": ad.name, "kind": "not_installed",
                                "message": f"the {ad.cli} CLI is not installed", "hint": ""})
    for cloud in requested_clouds(args):
        ad = registry.adapter(cloud)
        bucket = skipped if auto else failures
        try:
            if cloud == "aws":
                if args.aws_all_profiles:
                    found, left_out = aws_all_profiles(ad, runner)
                    skipped.extend(left_out)
                elif args.aws_profile:
                    found = ad.resolve(runner, list(args.aws_profile), list(args.aws_region))
                else:
                    found = ad.default_scopes(runner)
                if args.aws_region:
                    for s in found:
                        s.regions = list(args.aws_region)
            elif cloud == "gcp":
                if args.gcp_all_projects:
                    found = ad.list_scopes(runner)
                elif args.gcp_project:
                    found = ad.resolve(runner, list(args.gcp_project), [])
                else:
                    found = ad.default_scopes(runner)
            else:
                if args.azure_all_subscriptions:
                    found = ad.list_scopes(runner)
                elif args.azure_subscription:
                    found = ad.resolve(runner, list(args.azure_subscription), [])
                else:
                    found = ad.default_scopes(runner)
        except CallError as e:
            bucket.append({"cloud": cloud, "kind": e.kind, "message": e.message[:300],
                           "hint": ad.sign_in_hint(None) if e.kind in _HINT_KINDS else ""})
            continue
        if not found:
            bucket.append({"cloud": cloud, "kind": "no_scope", "message": "nothing selected to scan",
                           "hint": ad.sign_in_hint(None)})
        scopes.extend(found)
    return scopes, failures, skipped


def access_check(args, runner) -> dict:
    """Build the scopes, run the access check, and decide. With nothing named, a cloud whose
    identity check fails is skipped (and reported) rather than stopping the run."""
    auto = nothing_named(args)
    scopes, failures, skipped = build_scopes(args, runner, auto)
    checks = run_preflight(runner, scopes)
    if auto:
        kept = []
        for c in checks:
            if c.signed_in:
                kept.append(c)
                continue
            err = c.identity_error or {"kind": "not_signed_in", "message": "not signed in"}
            skipped.append({"cloud": c.scope.cloud, "scope": c.scope.label, "kind": err["kind"],
                            "message": err["message"][:300], "hint": c.sign_in_hint})
        checks = kept
        scopes = [c.scope for c in checks]
    code, skip = decide(checks, failures, args)
    return {"scopes": scopes, "checks": checks, "failures": failures, "skipped": skipped,
            "code": code, "skip": skip}


def decide(checks: list, failures: list, args) -> Tuple[int, set]:
    if failures or not checks or any(not c.signed_in for c in checks):
        return EXIT_NOT_SIGNED_IN, set()
    if any(c.missing for c in checks) and not args.continue_without_permissions:
        return EXIT_MISSING, set()
    if any(c.identity and c.identity.can_write == "yes" for c in checks) and not args.allow_write_identity:
        return EXIT_CAN_WRITE, set()
    skip = {(c.scope.id, m["collector"]) for c in checks for m in c.missing}
    return EXIT_OK, skip


def _one_line(message: str, limit: int = 300) -> str:
    return " ".join(str(message or "").split())[:limit]


def preflight_text(checks: list, failures: list, code: int, skipped: Optional[list] = None) -> str:
    out = ["Access check", "============"]
    for f in failures:
        out.append(f"[{CLOUD_LABELS.get(f['cloud'], f['cloud'])}] could not start ({f['kind']}): "
                   f"{_one_line(f['message'])}")
        if f.get("hint"):
            out.append(f"  {f['hint']}")
    for k in skipped or []:
        where = f" {k['scope']}" if k.get("scope") else ""
        out.append(f"[{CLOUD_LABELS.get(k['cloud'], k['cloud'])}]{where} skipped, "
                   f"{k.get('why', 'no cloud was named')} ({k['kind']}): {_one_line(k['message'])}")
        if k.get("hint"):
            out.append(f"  {k['hint']}")
    for c in checks:
        s = c.scope
        regions = f" · {len(s.regions)} regions" if s.regions else ""
        out.append(f"[{CLOUD_LABELS.get(s.cloud, s.cloud)}] {s.label}{regions}")
        if not c.signed_in:
            err = c.identity_error
            if err is None or err["kind"] == "not_signed_in":
                out.append("  Not signed in" + (f": {_one_line(err['message'])}" if err else "."))
                if c.sign_in_hint:
                    out.append(f"  {c.sign_in_hint}")
            else:  # not a sign-in problem: show what went wrong, without a sign-in hint
                out.append(f"  Couldn't check the identity ({err['kind']}): {_one_line(err['message'])}")
            continue
        if c.identity:
            out.append(f"  Signed in as {c.identity.principal}")
            if c.identity.can_write == "yes":
                out.append(f"  Can write: yes ({c.identity.write_reason}). The scan itself stays read-only, "
                           f"but a read-only identity is recommended.")
            elif c.identity.can_write == "unknown":
                out.append("  Can write: couldn't tell" +
                           (f" ({c.identity.write_reason})" if c.identity.write_reason else ""))
        if c.missing:
            out.append("  Missing read access:")
            for m in c.missing:
                out.append(f"    - {m['collector']}: {', '.join(m['permissions'])}")
            if c.grant:
                out.append("  How to grant it (someone allowed to manage access must run this; "
                           "this scan never changes access):")
                out.extend("    " + line for line in c.grant.splitlines())
        not_used = [n for n in c.not_applicable if n not in c.blocked_by_policy]
        if not_used:
            out.append(f"  Not in use here: {', '.join(not_used)}")
        if c.blocked_by_policy:
            out.append(f"  Blocked by an organization policy (SCP) in {c.probe_region or 'the probed region'}, "
                       f"so not checked there (no grant would change this): {', '.join(c.blocked_by_policy)}")
        for e in c.errors:
            out.append(f"  Couldn't check {e['collector']}: {e['kind']}: {e['message'][:160]}")
        if not c.missing:
            out.append("  Ready.")
    verdict = {
        EXIT_OK: "Result: ready to scan.",
        EXIT_MISSING: "Result: STOP. Required read access is missing (see above).",
        EXIT_CAN_WRITE: ("Result: STOP. This identity can write. Ask the user to confirm, then re-run with "
                         "--allow-write-identity (the scan stays read-only), or use a read-only identity."),
        EXIT_NOT_SIGNED_IN: ("Result: STOP. Sign in first, or fix the error shown above." if checks or failures
                             else "Result: STOP. No cloud is ready to scan: sign in to one first (see above)."),
    }[code]
    out.append(verdict)
    if code == EXIT_OK and skipped:
        out.append("Skipped clouds, accounts and profiles are not part of this scan.")
    return "\n".join(out) + "\n"


def make_out_dir(path: Path) -> None:
    """Create the results folder. A folder the scan creates is private to the user (0700) and
    carries a .gitignore, so resource names and identifiers aren't committed by accident."""
    created = not path.exists()
    path.mkdir(parents=True, exist_ok=True)
    if created:
        os.chmod(path, 0o700)
        (path / ".gitignore").write_text("*\n", encoding="utf-8")


def _dump(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")


def cmd_list(args, runner) -> int:
    result = {}
    for cloud in selected_clouds(args.clouds):
        ad = registry.adapter(cloud)
        try:
            scopes = []
            for s in ad.list_scopes(runner):
                d = s.to_dict()
                if s.status:  # visible but not usable now: say how to fix it
                    d["hint"] = ad.sign_in_hint(s)
                scopes.append(d)
            result[cloud] = {"scopes": scopes}
        except CallError as e:
            result[cloud] = {"error": e.kind, "message": e.message[:300], "hint": ad.sign_in_hint(None)}
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return EXIT_OK
    for cloud, info in result.items():
        print(f"[{CLOUD_LABELS[cloud]}]")
        if "error" in info:
            print(f"  {info['error']}: {info['message']}\n  {info['hint']}")
            continue
        if not info["scopes"]:
            print("  nothing reachable")
        for s in info["scopes"]:
            if s.get("status"):
                print(f"  {s['label']}  ({s['status']})")
                print(f"    {s['hint']}")
            else:
                print(f"  {s['id']}  {s['label']}")
    return EXIT_OK


def cmd_permissions(args) -> int:
    ad = registry.adapter(args.cloud)
    print(f"Read permissions pqc-cloud-scan needs on {CLOUD_LABELS[args.cloud]}:")
    print("\nAccess check:")
    for p in getattr(ad, "permissions", []):
        print(f"  {p}")
    for c in registry.collectors_for(args.cloud):
        print(f"\n{c.name}:")
        for p in c.permissions:
            print(f"  {p}")
    return EXIT_OK


def cmd_preflight(args, runner) -> int:
    acc = access_check(args, runner)
    print(preflight_text(acc["checks"], acc["failures"], acc["code"], acc["skipped"]), end="")
    return acc["code"]


def one_line(summary: dict) -> str:
    """The result in one line, for progress updates after each account, project or subscription."""
    rows = summary["rows"]
    urgent = rows["key_exchange"]["total"] + rows["data_keys"]["total"]
    later = rows["certificates"]["total"] + rows["signing_keys"]["total"]
    flagged = summary.get("flagged", {}).get("total", 0)
    return (f"{flagged} on the NSA inventory list · {urgent} urgent · {later} later · "
            f"{rows['unknown']['total']} unknown · "
            f"{rows['safe']['total']} safe or hybrid · {rows['not_checked']['total']} checks not run")


def write_results(out: Path, result, scopes: list, mode: str, extra_run: dict) -> str:
    summary = summarize(result, scopes)
    meta = {"date": datetime.datetime.now(datetime.timezone.utc).date().isoformat(), "mode": mode,
            "version": __version__}
    _dump(out / "inventory.json", [a.to_dict() for a in result.assets])
    _dump(out / "findings.json", [f.to_dict() for f in result.findings])
    _dump(out / "coverage.json", [c.to_dict() for c in result.coverage])
    summary_md = render_summary(summary, meta)
    (out / "summary.md").write_text(summary_md, encoding="utf-8")
    if mode == "verbose":
        (out / "report.md").write_text(render_report(result, summary, meta), encoding="utf-8")
    run = {"tool": "pqc-cloud-scan", "version": __version__, "rules_versions": data.rules_versions(), "mode": mode,
           "scopes": [s.to_dict() for s in scopes], "python": platform.python_version(),
           "result_line": one_line(summary)}
    run.update(extra_run)
    _dump(out / "run.json", run)
    return summary_md


def _scope_slug(scope) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "-_." else "-" for ch in (scope.id or scope.label or "scope"))
    return f"{scope.cloud}-{safe}"


def cmd_plan(args, runner) -> int:
    """Print one scan command per account, project or subscription, then the combine command, so results
    can be reported as each one finishes."""
    acc = access_check(args, runner)
    if acc["code"] != EXIT_OK:
        print(preflight_text(acc["checks"], acc["failures"], acc["code"], acc["skipped"]), end="")
        return acc["code"]
    started = datetime.datetime.now(datetime.timezone.utc)
    run_dir = Path(args.out) if args.out else Path("pqc-scan-results") / started.strftime("%Y-%m-%dT%H%M%S")
    script = shlex.quote(str(Path(__file__).resolve()))
    common = ["--mode", args.mode]
    if args.allow_write_identity:
        common.append("--allow-write-identity")
    if args.continue_without_permissions:
        common.append("--continue-without-permissions")
    for flag, value in (("--gcp-impersonate", args.gcp_impersonate),
                        ("--gcp-access-token-file", args.gcp_access_token_file)):
        if value:
            common += [flag, value]
    for region in args.aws_region:
        common += ["--aws-region", region]
    for k in acc["skipped"]:
        where = f" {k['scope']}" if k.get("scope") else ""
        print(f"# skipped: {CLOUD_LABELS.get(k['cloud'], k['cloud'])}{where} ({k.get('why', k['kind'])})")
    print(f"# {len(acc['scopes'])} scans. Run each command on its own, in this order, then the last one.")
    for s in acc["scopes"]:
        if s.cloud == "aws":
            pick = ["--clouds", "aws"] + (["--aws-profile", s.profile] if s.profile else [])
        elif s.cloud == "gcp":
            pick = ["--gcp-project", s.id]
        else:
            pick = ["--azure-subscription", s.id]
        argv = ["scan"] + pick + common + ["--out", str(run_dir / _scope_slug(s))]
        print(f"python3 {script} " + " ".join(shlex.quote(a) for a in argv) + f"   # {s.label}")
    print(f"python3 {script} combine {shlex.quote(str(run_dir))} --mode {args.mode}   # the combined result")
    return EXIT_OK


def _load(path: Path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def cmd_combine(args) -> int:
    folders = []
    for d in map(Path, args.dirs):
        if (d / "run.json").exists():
            folders.append(d)
        else:  # a run folder: every result folder inside it
            folders += sorted(p for p in d.iterdir() if p.is_dir() and p.name != "combined" and (p / "run.json").exists())
    if not folders:
        print("combine: no scan results found in " + ", ".join(args.dirs), file=sys.stderr)
        return EXIT_USAGE
    assets, findings, coverage, scopes = {}, {}, {}, {}
    for d in folders:
        for a in _load(d / "inventory.json"):
            a = dict(a)
            a.pop("asset_id", None)
            a["crypto"] = [CryptoUse(**u) for u in a.get("crypto", [])]
            obj = Asset(**a)
            assets[obj.sort_key()] = obj
        for f in _load(d / "findings.json"):
            obj = Finding(**f)
            findings[obj.sort_key()] = obj
        for c in _load(d / "coverage.json"):
            obj = Coverage(**c)
            coverage[(obj.cloud, obj.scope, obj.collector, obj.region)] = obj
        run = _load(d / "run.json") or {}
        for s in run.get("scopes", []):
            scopes[(s["cloud"], s["id"])] = Scope(**s)
    result = ScanResult(assets=[assets[k] for k in sorted(assets)], findings=[findings[k] for k in sorted(findings)],
                        coverage=[coverage[k] for k in sorted(coverage)])
    out = Path(args.out) if args.out else Path(args.dirs[0]) / "combined"
    make_out_dir(out)
    summary_md = write_results(out, result, [scopes[k] for k in sorted(scopes)], args.mode,
                               {"combined_from": [str(d) for d in folders]})
    print(summary_md)
    print(f"Files: {out.resolve()}")
    if args.mode == "verbose":
        print(f"Full report: {(out / 'report.md').resolve()}")
    return EXIT_OK


def cmd_scan(args, runner) -> int:
    started = datetime.datetime.now(datetime.timezone.utc)
    acc = access_check(args, runner)
    scopes, checks, failures, code = acc["scopes"], acc["checks"], acc["failures"], acc["code"]
    print(preflight_text(checks, failures, code, acc["skipped"]))
    if code != EXIT_OK:
        return code
    out = Path(args.out) if args.out else Path("pqc-scan-results") / started.strftime("%Y-%m-%dT%H%M%S")
    make_out_dir(out)
    def progress(scope, done: int, total: int, resources: int, not_run: int) -> None:
        note = f", {not_run} checks not run" if not_run else ""
        print(f"  collected {done}/{total}: [{CLOUD_LABELS.get(scope.cloud, scope.cloud)}] {scope.label} "
              f"({resources} resources{note})", file=sys.stderr, flush=True)

    result = run_scan(runner, scopes, max_workers=args.max_workers, skip=acc["skip"],
                      progress=progress if len(scopes) > 1 else None)
    _dump(out / "preflight.json", {"failures": failures, "skipped": acc["skipped"],
                                   "checks": [c.to_dict() for c in checks]})
    summary_md = write_results(out, result, scopes, args.mode, {
        "started_at": started.isoformat(),
        "finished_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "argv": sys.argv[1:]})
    if len(scopes) == 1:
        print(f"Result for {scopes[0].label}: {one_line(summarize(result, scopes))}\n")
    print(summary_md)
    print(f"Files: {out.resolve()}")
    if args.mode == "verbose":
        print(f"Full report: {(out / 'report.md').resolve()}")
    return EXIT_OK


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(list(sys.argv[1:] if argv is None else argv))
    registry.load_clouds()
    if args.command == "permissions":
        return cmd_permissions(args)
    if args.command == "combine":
        return cmd_combine(args)
    runner = make_runner(args)
    if args.command == "list":
        return cmd_list(args, runner)
    if args.command == "preflight":
        return cmd_preflight(args, runner)
    if args.command == "plan":
        return cmd_plan(args, runner)
    return cmd_scan(args, runner)


if __name__ == "__main__":
    sys.exit(main())
