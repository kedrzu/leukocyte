# Rules files scope themselves; the runtime knows no repos

## Status

Accepted, 2026-12-02. Supersedes repo scoping: registered repos, attribution of processes to a repo
from `.git` and `commondir`, `p.repo`, and the personal rules file at `~/.config/leukocyte/rules.lua`.

## Context

Up to 0.3 the config listed repos. The daemon attributed each process to a repo at first sight, from
the `.git` entry of its working directory (worktrees through `commondir`, submodules to their
superproject), kept that in memory, and let a repo's `.leukocyte/rules.lua` judge only processes
attributed to it. A personal file judged everything.

Four days of observe mode on the owner's machine with one repo registered, reviewed 2026-12-02:

- Precision was right: 4 processes flagged, all `tail -f …/healed-verify*` monitors left by dead
  agents.
- Recall was poor because of attribution. The daemon restarted twice (2026-12-01, 12:33 and 16:14
  UTC, `config_loaded` in the action log) and recomputed attribution from working directories. A
  process whose worktree had already been deleted has no `.git` ancestor, got no repo, and no repo
  rule saw it again. Agents usually finish by deleting their worktree, so the most clearly abandoned
  processes escaped: on 2026-12-02 several `tail -f` monitors, an 11-day-old agent shell and 11
  `agent-browser` daemons 5 to 12 days old were still running.
- macOS still reports the working directory of a process after the directory is deleted
  (`lsof -d cwd` shows the old worktree path; `tests/facts.rs`
  `the_cwd_of_a_deleted_directory_is_still_reported` checks it on every run), so a path prefix test
  holds for a deleted worktree where a `.git` lookup cannot.

## Options Considered

- **Persist attribution across restarts.** Fixes the restart case only for processes seen before
  the worktree went; adds a store with staleness and pid-reuse problems, and keeps git knowledge
  (worktrees, submodules, `commondir`) in the runtime.
- **Attribute by path prefix in the runtime.** Register roots instead of repos. Survives deletion,
  but the runtime still decides scope, and the roots are per machine while the config is not where
  the repo's policy lives.
- **Thin runtime, rules scope themselves.** Every rules file judges every process; a file about one
  repo compares `p.cwd` with that repo's checkouts, which it reads from a per-machine data file.

## Decision

The third.

- The runtime has no logic about repos, worktrees, submodules or git. `config.toml` holds `rules`,
  a list of absolute paths of rules files; `leukocyte add` and `remove` take a file. All files are
  equal: no personal file, no scope.
- A rules file's data file is its sibling with the extension `.json` (`rules.lua` → `rules.json`),
  by convention rather than a flag. The daemon parses it as JSON without interpreting it and exposes
  it as the read-only global `data` (`{}` without the file). Invalid JSON is a load error of the
  rules file: the previous rules stay in force and `rules_error` is logged, as for a broken
  `rules.lua`. The data file is watched and reloaded with its rules file.
- A `judge` may return `false`: no verdict, whatever the declarative part says. Without it, a rule
  could leave a process outside its repo only by `protect`, which would veto other files' kills.
- `newer_twins` counts processes with the same executable and argv anywhere; a rule narrows by
  `p.cwd` itself.
- Kept as runtime facts, because Lua cannot keep memory across scans: cwd, argv, origin and
  `abandoned`, idle, sockets, the process tree; and the mechanics: verdict merge, quarantine, fuse,
  kill.
- A config with the old `repos` key is rejected as a config error (logged, notified, shown by
  `status`) that says to register the rules files with `leukocyte add`; there is no migration, as
  there were no users besides the owner.

## Consequences

- A process left by a deleted worktree is judged like any other, before and after a daemon restart.
- Policy stays versioned in the repo that owns it; machine-specific paths live in a generated,
  gitignored data file next to it. A repo whose data file is missing gets `data = {}`, so a file
  written as in the guide decides nothing rather than everything.
- Every registered file evaluates every matched process: a broad `match` in one file reaches every
  project. The guide makes declining outside the repo part of the checklist before `enforce = true`.
- Removing `p.repo` and widening `newer_twins` change `api = 1` in place, against the rule API
  decision's "changing a field's meaning needs `api = 2`"; acceptable only because no rules file
  outside the owner's machine exists yet.
