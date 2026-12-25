# Spawn brief header (paste at top of every subagent brief)
- Hosts: dev/build/test on juju-vm via `vm @repo exec ...` (full words
  lead: read/search/git/edit; x/r/s/g/e aliases). Pi = services only. Never edit Muse VM mirrors; they are
  read-only inventory targets.
- Cwd is stateless: `@repo[/sub]`, `--cwd`, or `VM_CWD`; no cd-boilerplate,
  no sticky cwd. Quota first: `vm bridge usage` before bridge rounds.
- Waiting: `vm wait unit|port|file|bridge --turn <id>` or background
  handoff. No sleep-polling, no sleep as a progress proxy, no long sleep
  before a cheap check. A bounded wait to a known reset/event is allowed
  only when this brief states why and what happens after.
- Git: one worktree per task; fetch first, branch from `origin/main`,
  never shared local main as base or scratchpad. Stacked commits on the
  named branch; push early when authorized (unpushed = invisible to
  other agents); no bundle-transfer. Pre-merge, list ride-along
  commits; merge/install only if the brief names it.
- Scope: named files only; docs on the Muse VM are proposed in templates,
  not edited live. Checkpoint STATE after every step; report commits,
  tests actually run, and anything blocked, in full sentences.
