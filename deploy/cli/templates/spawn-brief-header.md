# Spawn brief header (paste at top of every subagent brief)
- Hosts: dev/build/test on juju-vm via `vm2 @repo x ...` (opt-in Wave A;
  live `vm` untouched). Pi = long-running services only. Never edit
  Muse VM mirrors; they are read-only inventory targets.
- Cwd is stateless: `@repo[/sub]`, `--cwd`, or `VM_CWD`; no cd-boilerplate,
  no sticky cwd. Quota first: `vm2 bridge usage` before bridge rounds.
- Waiting: `vm2 wait unit|port|file|bridge --turn <id>` or background
  handoff. No sleep-polling, no sleep as a progress proxy, no long sleep
  before a cheap check. A bounded wait to a known reset/event is allowed
  only when this brief states why and what happens after.
- Transfer: no bundle-transfer. Commit stacked on the named branch in the
  named worktree; push only when the brief explicitly authorizes it
  (`vm2 @repo x git push`), never merge/install unless named.
- Scope: named files only; docs on the Muse VM are proposed in templates,
  not edited live. Checkpoint STATE after every step; report commits,
  tests actually run, and anything blocked, in full sentences.
