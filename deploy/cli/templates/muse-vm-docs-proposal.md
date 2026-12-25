# Proposed Muse VM doc edits (T2) — NOT applied live

Status: proposal for coordinator/owner review. Wave A rule: nothing in
this file edits `~/AGENTS.md`, skills, or brief templates on the Muse
VM. Apply only as a reviewed diff, after the mirror inventory
(`mirror_audit.py`, read-only, explicit paths) has been reviewed and
any quarantine/deletion separately authorized by the owner.

## 1. AGENTS.md — VM-first development entry

Replace the mirror/bundle-transfer wording with:

> Development, builds and bridges run on juju-vm, not on this Muse VM
> and not on the Pi (Pi = long-running/high-uptime services only).
> Edit remote files through the low-token CLI (full path,
> `~/workspace/bin` is not on PATH), never by editing a local mirror
> copy in this workspace: mirrors are read-only inventory targets,
> not permanent homes and not a transfer mechanism. Bundle-transfer
> is retired: commit stacked on the named branch in the named
> worktree on juju-vm and, when the brief authorizes it, push
> directly (`vm2 @repo x git push`). During Wave A use the opt-in
> `vm2`/`pi2`/`mcp2`/`desk`; live `vm`/`mcp` stay untouched until
> the T5 cutover. Waiting is `vm2 wait unit|port|file|bridge
> --turn <id>` or a background handoff, never sleep-polling.

Keep the existing `vm` subcommand table; add `wait`/`bridge` rows
pointing at `vm2 wait --help` / `vm2 bridge --help` so the table
cannot drift from the CLI.

## 2. AGENTS.md — sleep rule (already softened; keep verbatim intent)

> Long sleep needs a stated reason: sleeping to a known reset/event
> time is fine if the brief says why and what happens after;
> sleeping as a progress proxy or before a cheap check is not.
> Prefer `vm2 wait ...`, short polling with a deadline, or a
> background handoff; coordinator briefs state checkpoint cadence
> and start from `templates/spawn-brief-header.md`.

## 3. Housekeeping skill — workspace registry

Delete any "mirrors are permanent" wording. Proposed registry entry:

> Local mirrors of juju-vm repos (if any remain) are transient,
> read-only inventory targets. They are never edited, never a
> source of truth, and never deleted/quarantined autonomously:
> `deploy/cli/mirror_audit.py --mirror PATH... --bundle PATH...
> --remote-map NAME=REMOTE_PATH` produces a read-only inventory
> (CLEAN_VERIFIED vs BLOCKED_*); the owner authorizes any move or
> deletion after reviewing it. The weekly tidy must not age-prune
> a mirror or bundle that the inventory has not classified
> CLEAN_VERIFIED.

## 4. Git/push skills and brief templates

- Remove bundle-transfer steps (`git bundle create`, transfer,
  unbundle) everywhere; replace with: stacked commits on the named
  branch in the named worktree, `vm2 @repo x git push` only when
  the brief explicitly authorizes push, merge/install only when
  named. A bundle file found in the workspace is an inventory
  target for `mirror_audit.py --bundle`, not a workflow step.
- Every spawn brief starts from `templates/spawn-brief-header.md`
  (hosts, stateless cwd, quota preflight via `vm2 bridge usage`,
  wait primitive + softened sleep rule, transfer/scope rules).
- Briefs name whose approval gates merge/push/install; "approved"
  without a name is not an approval.

## 5. Connector docs (custom.juju_vm_mcp / custom.pi_muse)

Add one line each: opt-in Wave A names are `vm2`/`pi2`/`mcp2`
(installed by `deploy/cli/install_cli.py --mode opt-in`); `vm2
wait`/`vm2 bridge usage` replace sleep-polling and quota guessing.
Do not rename the live `vm`/`mcp` entries until T5 cutover.
