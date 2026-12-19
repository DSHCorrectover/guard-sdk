# Public Beta — Receipt Verification Model

**Status:** open · **Cost:** free during beta · **No keys, no credentials, no payment ever asked.**

This is an invitation to put our receipt verification model under real load.
The model: agent actions produce Ed25519-signed receipts with
missing-field-invalid semantics — if a binding is missing, the receipt is
invalid, not merely weak. Third parties verify offline with only the public
key and the receipt file (`src/receipt.mjs`, `src/index.mjs`, MIT).

## What beta participants get

1. **A verifier** (`src/`, MIT) — verify any receipt offline, today.
2. **Signed receipts for scenarios you submit** — you describe agent actions
   in your enrollment issue; we run them through the pipeline and return
   receipts (accept + refusal cases, so you see the invalid path, not just
   the happy path).
3. **A batch of conformance vectors** with SHA-256 manifest pins — enough to
   wire your own checks; the manifest hash lets you prove the batch you hold
   is the batch we signed.

## What the beta does not include

- **The scoring/decision pipeline itself.** Receipts are the output; how
  verdicts are derived stays in-house. Deliberate: it keeps the model honest
  (you verify claims we cannot quietly re-derive) and it is why participant
  scenario data stays yours.
- **Vector construction logic.** You receive pinned batches and their hashes —
  verifiable, not regenerable. Batches are participant-distinguishable, so
  leaked material is traceable to the enrollment it was issued to.
- Anything normative. This is a product test, not standards work; standards
  discussion happens in its own venues.

## Canary note

Each enrollment is assigned an ID that appears in the receipts returned to
that participant. If you redistribute your receipts, redistribute them with
their IDs — that is the point.

## How to join

Open an issue with the **Beta enrollment** template. We reply with an
enrollment ID and your first batch. Order of arrival wins when load is capped.

## Boundaries we hold

- We never ask for keys, credentials, wallet access, or payment.
- Scenario descriptions must not contain secrets or personal data.
- Beta feedback may be quoted publicly (attributed to your GitHub handle)
  unless you mark it "private feedback" in the issue.
