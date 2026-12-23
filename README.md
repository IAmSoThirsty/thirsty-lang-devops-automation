# Thirsty-Lang DevOps Automation

A local deployment and recovery tool for an isolated fixture stack. It installs as
`tl-deploy` and requires **Thirsty-Lang 0.9.25**. The service answers real HTTP
requests on loopback and reads the active release from SQLite. Publishing a
release changes what that service returns without running deployment scripts.

The policy in `decide.thirsty` validates manifests and decides whether to
preview, approve, deploy, roll back, restore, or refuse. The host cannot apply
a change unless it gets the exact permitted action from that program and a live
grant. Python implements the database transaction, file input and loopback
server. This is not a native Thirsty-Lang SQLite or HTTP implementation.

## Run the fixture

On Linux from this checkout:

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
db="$(mktemp -d)/release.db"
tl-deploy --db "$db" init
tl-deploy --db "$db" preflight lab
tl-deploy --db "$db" plan deploy lab --file fixtures/stable.json
```

Review the displayed before/after and copy the `review` value into the next
command. Then copy its `grant` value into the final command. An approval
expires after two minutes and can be used only once.

```sh
tl-deploy --db "$db" approve deploy lab --file fixtures/stable.json --review REVIEW
tl-deploy --db "$db" apply deploy lab --file fixtures/stable.json --grant GRANT
tl-deploy --db "$db" serve lab --port 8765
```

In a second terminal (use the same database path):

```sh
tl-deploy --db "$db" probe lab --port 8765 --timeout 1
tl-deploy --db "$db" logs lab
tl-deploy --db "$db" backup lab > release-backup.json
```

Try `fixtures/unhealthy.json` as the next deployment. The existing loopback
service returns HTTP 503 and `tl-deploy --db "$db" alerts lab` shows a
`degraded` event. To recover, repeat plan, approve, and apply with
`rollback lab --revision 1`; the server responds 200 and the target records a
`recovered` event. To recover into a different database, initialize that file
and repeat the three steps with `restore lab --file release-backup.json`.
The backup is a portable release manifest and checksum, not a database dump.

## Boundaries

- Preflight and plan open the database read-only. Approval binds the exact
  proposal, current generation, target, database identity, operation, adapter,
  policy, and guest code. Changed inputs or policies require a new approval.
- The approved effect, claimed grant, alert event, and durable HAP-1 receipt
  share a transaction. A refused transition reports a receipt without recording
  a successful write. No-change requests do not create revisions.
- This is a single-operator, isolated reference stack, not a remote deployer or
  production scheduler. Access to the database directory is the trust boundary.
  It does not authenticate users, sign backups, send alerts, execute arbitrary
  commands, or demonstrate a cloud provider integration. The HTTP service has
  no write routes and is intended for synthetic data, not shared machines.
- Checksums detect accidental changes; they do not authenticate the backup.
  Bring your own protected storage for external backup files.
- Only Linux verification is claimed. The observability and queue-worker
  portfolio integrations are not part of this local build.

[Wire and receipt contract](contracts/release-wire.md) ·
[Feature ledger](feature-ledger.json) · [Evidence](evidence/)

## Reproduce the checks

```sh
python tests/verify.py --runtime "$(command -v thirsty)"
```

MIT license. See [LICENSE](LICENSE).
