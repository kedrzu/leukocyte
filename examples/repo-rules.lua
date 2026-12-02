-- Example rules for a repository: commit as `<repo>/.leukocyte/rules.lua` and register it with
-- `leukocyte add <repo>/.leukocyte/rules.lua`. Every registered rules file judges every process
-- of yours, so this one scopes itself: its rules decide only about processes whose working
-- directory is under one of `data.roots`.
--
-- `data` is the sibling `rules.json` (see `repo-rules.json`), read by the daemon and never
-- interpreted. It holds what differs per machine, here the checkouts: generate it in the repo's
-- setup script and gitignore it. Without it `data` is `{}`, and these rules decide nothing.
--
-- `leukocyte check` shows what each rule would do now; nothing is killed until
-- `leukocyte mode enforce` and a rule's own `enforce = true` are both set.

-- Whether `path` is `root` or below it. A plain prefix test would let `/src/app` claim
-- `/src/app-old`.
local function under(path, root)
  return path == root or string.sub(path, 1, #root + 1) == root .. "/"
end

-- Whether the process runs in one of this repo's checkouts. The working directory of a process
-- whose worktree was deleted still reads as its old path, so this holds for it too.
local function in_repo(p)
  if p.cwd == nil then
    return false
  end
  for _, root in ipairs(data.roots or {}) do
    if under(p.cwd, root) then
      return true
    end
  end
  return false
end

-- A judge for rules that only need scoping: `false` declines a process outside the repo (no
-- verdict, so other rules files are not affected), nil keeps the declarative verdict.
local function only_in_repo(p)
  if not in_repo(p) then
    return false
  end
  return nil
end

return {
  api = 1,
  rules = {
    {
      -- `nx run` forks an executor per task; when the agent that ran it dies, the executor
      -- (and its children, such as `bun ./dist/local.js`) is reparented to launchd and lingers.
      name = "orphaned nx executors",
      match = "nx/dist/bin/run-executor.js",
      -- Orphaned and the agent or terminal that started it is dead. A process whose origin is
      -- unknown (first seen already orphaned, or after a daemon restart) is never abandoned.
      when = "abandoned",
      -- The whole subtree has used under 0.5 % of a core and 1 MiB/s of disk for 20 minutes.
      idle = "20m",
      judge = only_in_repo,
      enforce = true,
    },
    {
      -- A `bun test` whose agent died mid-run: watch mode, or a hung test keeping it alive.
      name = "abandoned bun test runners",
      match = "bun test",
      when = "abandoned",
      idle = "10m",
      judge = only_in_repo,
      enforce = true,
    },
    {
      -- Chrome for Testing and Playwright browsers carry `--remote-debugging-port` or
      -- `--remote-debugging-pipe`. Chrome launched from /Applications is never killed whatever
      -- a rule says, so this can only reach downloaded test browsers.
      name = "idle test browsers",
      match = "--remote-debugging-",
      -- Orphaned is enough: these browsers are often started by a test server whose origin
      -- is not known.
      when = "orphaned",
      idle = "10m",
      -- Called for every matched process, whatever `when` and `idle` say.
      judge = function(p)
        if not in_repo(p) then
          return false
        end
        -- A browser something is still connected to (a CDP client on its debugging port) is
        -- protected; `clients` is nil when the sockets cannot be read, and unknown protects too.
        if p.clients == nil or p.clients > 0 then
          return "protect", "a client is connected"
        end
        -- nil keeps the declarative verdict: kill when orphaned and idle 10m.
        return nil
      end,
      -- Report-only until trusted: `leukocyte log` shows "would kill" lines. Flip to true once
      -- they are all right.
      enforce = false,
    },
  },
}
