# Security policy

pqc-cloud-scan promises to be read-only. Anything that breaks that promise is a security issue.

## Please report privately

Use GitHub's private vulnerability reporting: **Security → Report a vulnerability** on this repository. Don't open a public issue for these.

In scope:
- a way to make the scanner, or Claude running the skill, change cloud state;
- a way to make it read or print secret values, data contents, startup scripts, app settings or access tokens;
- a way around the guard hook that the README doesn't already list as a known limit;
- a rule that reports something as safe or hybrid without an official source, or a classification that hides a real exposure.

Please include the command or input that triggers it, what happened, and the version (`scan.py --help` shows it, and `run.json` records it).

We aim to reply within three business days and to fix confirmed issues in a patch release.

## Supported versions

Only the latest release gets fixes during v0.x.

## The honest limits

The strongest protection is the identity you scan with. Use a read-only one (see `skills/pqc-cloud-scan/references/setup-*.md`). The guard hook and the scanner's allowlist are safety nets on top of that, not a sandbox.
