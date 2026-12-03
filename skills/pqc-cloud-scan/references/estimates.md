# Estimates: how difficulty, time and outage risk are judged

Every estimate is guidance for planning, not a promise. The report labels them that way, and so should you. Never give a percentage chance of an outage or a single "readiness score".

## Fix status

Reports show one of four labels. The two "no fix" kinds are always bold.

| Label | Meaning |
|---|---|
| Fix available | A setting or a key replacement exists today. |
| **No fix available yet** | The provider or the industry has no post-quantum option today. The report says what to do in the meantime and any announced date. |
| **No fix without replacing it** | You have to migrate to another service or design. The report names it. |
| Fix status unconfirmed | The rule has no verified official source yet. The item still shows as vulnerable or unknown, with the best current guidance marked unverified. |

Already-hybrid and safe items are counted but not listed as findings.

**Verification policy.** Unverified facts can make a result look worse, never better.
- Calling something vulnerable can rest on its identifier alone (an RSA key is an RSA key).
- Calling something hybrid or safe, and any fix status, needs a rule with a verified official source. Without one it is shown as unknown, or as `unconfirmed`.

## Urgency

- **Urgent:** key exchange and asymmetric encryption (key exchange, data keys wrapped with RSA/ECC). Traffic or data recorded today can be decrypted later, once a quantum computer exists ("harvest now, decrypt later").
- **Later:** signatures (certificates, signing keys, SSH and sign-in keys, tokens). They can only be forged once a quantum computer exists, so they are not retroactive.

## Difficulty

| Level | Meaning |
|---|---|
| Easy | One setting, one team, no code change. |
| Medium | Needs coordination with clients or apps, re-encryption, or key rotation with tooling. |
| Hard | Migrating to a different service, a parallel PKI, or several teams. |

## Time

Engineer effort as a range with a unit (minutes, hours, days or weeks). Each rule computes it as `base + per_item x count`: a fixed cost for the change plus a cost per affected resource. The summary shows totals per finding group; verbose mode also shows it per resource. It is working time, not elapsed time: it doesn't include change windows, approvals or waiting for partners.

## Outage risk

Low, Medium or High, always with a one-line reason.

| Level | Meaning |
|---|---|
| Low | The change is backward-compatible (a hybrid policy keeps a classical fallback), or the resource is unused. |
| Medium | Some clients or apps must change or re-encrypt, and rolling back is simple. |
| High | The change may break unknown external clients, or needs a coordinated cut-over: TLS 1.3 only on public endpoints, replacing a CA root, renegotiating a VPN with a partner's device. |

**Usage adjusts the risk** where the scan can see usage (planned for verbose mode; v0.1 does not collect usage and reports it as unknown):
- No activity during the whole usage window: risk becomes Low and the suggested fix becomes "delete or disable".
- Heavy use by external clients, or by clients that only speak classical key exchange: risk goes up one level.

## When you explain an estimate

- Give the level and the reason in one line, as the report does.
- Say what the estimate does not know: external clients, partner devices, change-control rules.
- If usage is unknown, say the risk assumes the resource is in use.
