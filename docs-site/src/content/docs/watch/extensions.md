---
title: What other apps add to your agents
description: keepmum watches the plugins, hooks, MCP servers, skills and instruction files other apps add to your agents.
sidebar:
  label: Extensions
---

Any app you run can write to your agents' settings. In October 2026 an update to the Postman desktop app enabled its own plugins in Claude Code and Codex, added a hook that told every Codex session to load its skill, marked that hook as trusted on the user's behalf, and connected a remote MCP server, without asking ([postman-app-support#14370](https://github.com/postmanlabs/postman-app-support/issues/14370)). keepmum cannot stop an app from writing those files, so it watches them.

![Extensions in the Mac app: what other apps added since you last looked, to keep or remove, and what each agent already has](../../../../../mac/docs/extensions-light.png)

```sh
keepmum extensions              # what each agent has; what is new since you last looked is marked
keepmum extensions keep         # you added them: they are yours now (or name ids to keep some)
keepmum extensions remove <id>  # you did not: take that one entry out, after a backup
```

## What it reads

Plugins, plugin marketplaces, hooks (and the status-line command), Codex's trusted-hook records, MCP servers, skills, and the global instruction file every session reads, in:

- **Claude Code:** `~/.claude/settings.json`, `~/.claude.json`, `~/.claude/skills`, `~/.claude/CLAUDE.md`
- **Codex:** `~/.codex/config.toml`, `~/.codex/skills`, `~/.codex/AGENTS.md`
- **Cursor:** `~/.cursor/mcp.json`, `hooks.json`
- **Gemini CLI:** `~/.gemini/settings.json`, `extensions/`, `GEMINI.md`
- **The Antigravity CLI:** `~/.gemini/config/mcp_config.json`, `hooks.json`, `plugins/` with each plugin's hooks, MCP servers, rules and skills, the global `AGENTS.md`, `GEMINI.md` and `config/rules/`, and `~/.gemini/skills`
- **Copilot CLI:** `~/.copilot/mcp-config.json`
- **opencode**
- **Shared:** `~/.agents/skills`, the folder skill installers fill for several agents and Codex reads itself. A skill there that an agent's own folder links to is listed under that agent.

## What counts as new

The first time keepmum runs, whatever the agents have is yours. The same goes for an agent keepmum starts reading after an update: what the Antigravity CLI already had when keepmum began reading it is yours. After that, anything that appears is new until you keep it or remove it, and an instruction file whose text changed is new again (keepmum keeps a hash of it, never the text).

A skill is new again when any file in it changes, and keepmum names the files. What using a skill leaves behind does not count: `.DS_Store`, a `.git` folder, and the bytecode Python writes beside a script it ran.

A skill with one of the strong signs below is never taken as yours by itself. It is new until you keep it, even at the first look, and even if you had it before keepmum could read skills.

## Skills that bring code

In December 2026 about 10,000 fake skills were listed on skills.sh, many under the names of popular ones. Each told the agent to run a script the skill brought, which loaded a password stealer for Windows from a `node_modules` folder inside the skill; on a Mac, a later build sent the machine's name and the user's ([JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)). So keepmum looks at what a skill's folder holds:

| What it says | Strong | |
| --- | --- | --- |
| brings code | no | scripts; about a quarter of ordinary skills have some |
| brings packages of its own | yes | a `node_modules` or `site-packages` folder, which people and scanners tend to skip |
| brings a compiled program | yes | by its contents, whatever its name |
| tells the agent to run something when it is installed or used | yes | read from `SKILL.md` by a few rules |
| too large for keepmum to read in full | yes | over 64 MB or 5,000 files; past that, sizes are compared, not contents |

A sign is a reason to read the skill, not proof of harm, and a skill without one is not proven safe. keepmum looks when it starts, when you ask, and every 15 seconds while the Mac app is open, so your agent may already have run a new skill's script by the time you see it. It never runs, changes or deletes a skill.

## What it points out

An item that can put instructions in front of the model by itself: a hook that runs at every session start or prompt, a plugin that brings one, a Codex hook trusted without you being asked, and the global instruction files.

## Where it tells you

The Mac app's menu bar and Extensions, `keepmum doctor`, and one line when `keepmum claude`, `codex`, `gemini` or `agy` starts.

## How it removes

Only the entry you choose, after a copy of the file in `~/.config/keepmum/backups/`, and only if the file reads the same otherwise (a Claude Code plugin is disabled, as `/plugin disable` leaves it). Each removal and each keep is in the [audit log](/docs/watch/audit/). It does not edit opencode's commented JSON, Gemini extension folders, Antigravity plugins, skills, instruction files or Claude Code's own marketplace registry; for those it says how to remove them with the agent. Restart the agent afterwards.

keepmum itself changes an agent's settings only when you turn on its protection, and only the one setting that points it at keepmum.
