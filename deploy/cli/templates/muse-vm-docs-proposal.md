# Proposed Muse VM doc edits (T2) — NOT applied live

Status: proposal for coordinator/owner review. Rule: nothing in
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
> directly (`vm @repo exec git push`). Waiting is
> `vm wait unit|port|file|bridge --turn <id>` or a background
> handoff, never sleep-polling.

Do not keep a `vm` subcommand table in Muse VM docs: it drifts and
buries the core. The spawn-brief header carries the tool card (core
exec/read/write/edit/search, then code-search/lsp/atomic-edit, one
example each, `@repo` cwd); `vm --help` is the full reference and
`vm tools NAME` the schema. Single-letter aliases stay in the CLI,
documented in one line, not as a parallel surface to learn.

## 2. AGENTS.md — sleep rule (already softened; keep verbatim intent)

> Long sleep needs a stated reason: sleeping to a known reset/event
> time is fine if the brief says why and what happens after;
> sleeping as a progress proxy or before a cheap check is not.
> Prefer `vm wait ...`, short polling with a deadline, or a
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
  branch in the named worktree, `vm @repo exec git push` only when
  the brief explicitly authorizes push, merge/install only when
  named. A bundle file found in the workspace is an inventory
  target for `mirror_audit.py --bundle`, not a workflow step.
- Every spawn brief starts from `templates/spawn-brief-header.md`
  (hosts, tool card with core + semantic examples and `@repo` cwd,
  quota preflight via `vm bridge usage`, wait primitive + softened
  sleep rule, git/scope rules). Discovery rides in the brief itself;
  briefs must not assume agents will go read CLI docs first.
- Briefs name whose approval gates merge/push/install; "approved"
  without a name is not an approval.

## 5. Connector docs (custom.juju_vm_mcp / custom.pi_muse)

Add one line each: live names are `vm`/`pi`/`mcp`/`desk`
(installed by `deploy/cli/install_cli.py --mode promote`);
`vm wait`/`vm bridge usage` replace sleep-polling and quota
guessing. Point at the spawn-brief tool card, not a local table.
