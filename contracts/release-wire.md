# Local release adapter

## Inputs

Names are lowercase ASCII letters, digits and hyphens, beginning with a letter
(up to 32 characters). A release is a JSON object with exactly `version` (1–40
characters), `message` (1–480 characters), and `ready` (Boolean). The host bounds
input files at 8 KiB, refuses duplicate keys, and checks exact backup format.
There is no command execution field. The program reads and writes JSON through
TARL-governed standard streams, with a step and byte ceiling. Its policy grants
only JSON/collections imports, input and output, and denies everything else.

The read-only plan models a transition from a database generation to a candidate
manifest. The plan fingerprint binds database identity, adapter/program/policy
hashes, operation, target, current revision, exact desired values and rollback
revision or backup digest. Approve checks the supplied fingerprint against a
fresh plan. The local SQLite grant lasts 120 seconds, is bound to that exact
fingerprint and target, and is consumed in the same transaction as a committed
effect. The host rechecks expiry immediately before use. The guest controls
whether the transition is allowed; SQLite serializes competing operations. Local
operator and host code are trusted. Anyone able to write the SQLite file can
bypass its policy and may also forge its logs.

## Receipts

`contract` reports HAP-1 registration and one capability declaration for each
of deploy, rollback, and restore. The CLI's governed call surface is the typed
plan/approve/apply interface. Approval references are opaque, short-lived IDs.
`apply` returns a HAP-1 call and matching receipt identifying the decision and effect. A committed
receipt includes an output digest and persists in the same SQLite transaction as
the release; `logs TARGET` returns only that target's committed receipts.
Pre-transaction host input failures use a structured error; guest refusals
return DENY/NOT_EXECUTED with no audit reference and make no database changes.
Host transaction failure returns an error without a success receipt.

Alerts record degraded/recovered transitions in the same transaction and are
read only by target. `probe` connects only to 127.0.0.1 with a wall-time deadline
and a bounded response; it refuses a response for another target. Exit codes:
0 success, 2 CLI usage, 3 refused input/authority, 4 unhealthy, timeout or
unreachable probe, 5 host failure, 130 interrupted.

## Recovery

Rollback is a new revision that reuses an earlier manifest on the same target.
Restore consumes a portable backup and applies it after a new approval to
the chosen target, including a target in a separately initialized database.
The backup's SHA-256 detects data corruption, not provenance or authorization.
