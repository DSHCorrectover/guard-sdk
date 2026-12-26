# guard-sdk

Receipt-gated decision core for AI agents: rule-engine verdicts wrapped in
Ed25519-signed five-binding receipts with missing-field-invalid semantics —
third parties verify offline with only the public key.

## What's inside

- `src/index.mjs` — decision core (fail-closed default, TTL'd rules, reason_class audit trail)
- `src/receipt.mjs` — five-binding receipt sign/verify (canonical JSON hash → Ed25519)
- `src/edwards.mjs` — small-order public-key property check (`8P = I`): rejects the zero-key forgery class that splits mainstream Ed25519 libraries, independent of the OpenSSL build (vectors: DOI 10.5281/zenodo.24618874)
- `vectors/` — rule-decision vectors, SHA-256 locked
- `test/` — 37-test suite incl. adversarial small-order regression

## Public beta — The Gauntlet

See [BETA.md](BETA.md). Enrollment: open an issue with the Beta enrollment
template. Free during beta; we never ask for keys, credentials, or payment.

## Performance note

The small-order property check adds a measured **~2.7 ms** per verify
(batch-inverted Edwards arithmetic, pure BigInt, OpenSSL-independent) and
runs before signature verification. Measured 2026-12-19 on the reference
environment.

## Tests

```bash
npm i && node test/run.mjs   # 37 PASS / 0 FAIL expected
```

MIT. Signed-off DCO.


## Commercial: the admission gate, installed

Security that **blocks and gets fixed** is what enterprises pay for; attestations alone are not. We run a fixed-fee 10-working-day pilot: the fail-closed admission gate (payments, permissions, deletions, deployments, data egress) installed into **your** gateway — self-hosted, signed receipts, human-review queue — plus an acceptance report + audit evidence pack (silent pass-through = 0, acceptance-tested).

Contact for formal quote / scoping: **wangguigui@correctover.com**

## Community
Reproducible verdicts, pilot inquiries, and the discussion floor live at **[correctover.com/community](https://correctover.com/community)** · GitHub Discussions: [correctover-scan](https://github.com/DSHCorrectover/correctover-scan/discussions/3)
