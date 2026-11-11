# Clean-room v1 — scope and phases (proposal)

**Status:** proposal only. No implementation started.
**Owner decision (2026-11-11):** do **not** ship a demo patch that implies compliance; scope
clean-room v1 as a separate phased effort. Authorization to start is still an owner choice
(default: not started).

## Why a clean-room rebuild rather than a patch

The seven open P0 gates (K-1) are not bugs in a feature; they are the evidence that the
product can be operated as a compliance tool. A patch that makes the demo look green while
the operational evidence is missing is the exact failure mode this project exists to avoid.
The existing `audit/shipment-candidate` branch stays frozen as a reference implementation.

## Phase 0 — decisions the owner must make before code

1. Scope: which of the seven P0s must close for a first external evaluation, and which are
   "not planned / by design" (mirrors decision #7 on the nine external gates).
2. Deployment target for v1: single-tenant self-hosted only, or hosted multi-tenant?
   This decides the storage and auth model, so it cannot be deferred.
3. Retention policy for evidence packs, and who can delete them (nobody, ideally).

## Phase 1 — evidence model (no UI)

- A run produces an immutable evidence bundle: inputs hash, rule set hash, output hash,
  operator identity, timestamp, and a chain over all of it.
- A verifier that recomputes every hash and refuses on any mismatch.
- Acceptance: a tampered bundle is refused with a named reason; a clean bundle verifies
  offline. No network required.

## Phase 2 — the seven P0s, each with an acceptance test in CI

| P0 | What "closed" means | Evidence |
|---|---|---|
| P0-1 | clean install from wheel in a fresh environment | CI job, log kept |
| P0-2 | non-root runtime image, no build toolchain | `docker run … which gcc` empty |
| P0-3 | auth + CSRF on every write path | negative tests |
| P0-4 | audit chain verified before every append | tamper test |
| P0-5 | lockout survives restart | restart test |
| P0-6 | backup/restore drill, documented | drill log |
| P0-7 | reconciliation is resumable and idempotent | interruption test |

Each row names the test, not a document. A P0 with no failing test is not closed.

## Phase 3 — operations

- Runbook and rollback exist before any deployment claim (C28).
- Restore drill on a schedule, with the restore actually served.
- Log retention and redaction defined and tested.

## Explicit non-goals for v1

- No multi-tenant hosted SaaS.
- No AI model in the evidence path.
- No compliance certification claim.

## Decision needed

Start Phase 0? Default: **no**, the branch stays frozen until the owner answers the three
Phase 0 questions.
