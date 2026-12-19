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

## The Gauntlet — try to forge a receipt

Beta comes with a standing challenge. Three tiers, same reward for each
(published erratum credit + your handle in the conformance ledger + a public
write-up of your find):

1. **Forge.** Produce a receipt that our verifier marks `valid: true` without
   holding the signer's private key.
2. **Diverge.** Produce a receipt or key where our verifier and your favorite
   Ed25519 library disagree on validity. We will publish the divergence — the
   small-order class already splits mainstream libraries (noble default
   accepts, node:crypto with OpenSSL 3.x spans accept-and-reject depending on
   build; evidence: DOI 10.5281/zenodo.24618874, one-command replay).
3. **False-positive.** Hand us a well-formed, ordinary key that our small-order
   check wrongly rejects. We treat this as a verifier bug of the same severity
   as a forgery.

Why you can trust the setup: the check in our verifier is a property test
(8P = identity on the Edwards curve), not an enumeration — there is no list to
gather and replay. The vectors that split mainstream libraries reject with
`reason: "small_order_pubkey"`, and the rejection is covered by regression
tests in this repository. Submission: open an issue on this repo with your
receipt/key and the verifier output. All findings verified offline against
this repo's pinned `src/`.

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
