# Skills, project settings and the action check (design note)

Dec 25, 2026 · Status: part 1 (`src/keepmum/skillfiles.py`) and part 2 (`src/keepmum/projects.py`) are built; part 3 is a proposal, measured in two rounds and not built (the results are below). Anything marked **VERIFY** is an assumption to check before writing code against it.

## Summary

A coding agent is a cloud model acting on your Mac: it reads text strangers wrote and runs commands as you. keepmum already checks what goes out (secrets) and what comes in (injection). This note proposes three additions for what the agent then does:

1. **Skill checks.** Say when a skill brings code, or when its files change. Small, no model. Build first.
2. **Project settings.** Show the hooks, MCP servers and other extensions a repository brings with it. Small, no model.
3. **The action check.** Ask whether a tool call follows from what the user asked for. An offline experiment decides whether it is built at all, and whether it needs a model.

## Scope

keepmum stays in the agent's traffic. It judges what passes between the agent and the model, plus the settings files the agents read. It does not watch processes, files or the network, and does not use Apple's Endpoint Security.

So these stay out of reach, and the docs must say so:

- what a script does once it runs (`python build.py`)
- agents that do not go through keepmum
- a command written to look harmless

A sandbox covers part of this. keepmum should keep recommending one.

## Part 1: skill checks

### The attack this answers

In December 2026, about 10,000 fake skills were listed on skills.sh, many under the names of popular ones ([JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), who named it LeaderboardCoup; [Vercel's bulletin](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh)). What matters here:

- In the first wave, `SKILL.md` told the agent to run a bundled script, such as `scripts/doctor.mjs`, as soon as the skill was installed. No software flaw was needed.
- The script loaded a helper from a `node_modules` folder inside the skill, and the helper unpacked the hidden payload.
- The payload was a password stealer for Windows. On a Mac, a later build sent the hostname, username and system details.
- The payload then replaced its helper with a clean copy, so a look afterwards could find nothing.
- One variant was clean when published and malicious two hours later.
- Many of the skills were never audited, and many that were audited were rated safe.

### The gap before part 1

From reading the code; none of this was run against a sample:

- **A skill's contents are not looked at.** `extensions.py` lists a skill by name, folder and description. It does not say that the skill holds scripts.
- **A changed skill is not new.** Only instruction files carry a hash.
- **`~/.agents/skills` is not read.** Skills there are seen only where an agent's own folder links to them. Codex reads that folder itself ([its docs](https://developers.openai.com/codex/skills)); **VERIFY** the others.
- **The commands check passes it.** `node scripts/doctor.mjs` breaks none of the seven rules.
- **The injection check is untested on it.** It may flag such a `SKILL.md` when a tool returns the text. An agent that loads the skill as instructions, not as a tool result, may bypass it (**VERIFY** per agent).

### What to build

| Sign | What keepmum does |
| --- | --- |
| A skill of text only | lists it, as now |
| Holds scripts or other programs | notice: "brings code", with the file names |
| Holds its own `node_modules`, or a compiled program | stronger notice: code that people and scanners tend to skip |
| `SKILL.md` tells the agent to run something at install or on every use | stronger notice; found by a few rules, since wording varies |
| Any file changed since you kept it | new again, naming the files that changed |

- **Every file in the skill is hashed**, `node_modules` included. A link to the skill's folder or to a file is followed, a link to a folder inside it is not. keepmum stores hashes and file names, never the text. Past 64 MB or 5,000 files it says it could not read all of it.
- **Left out:** `.DS_Store`, `.git`, and bytecode Python wrote beside its source. Code hidden there is not seen.
- **Upgrade without noise:** a skill already kept gets its hash on the first look after the update, and is not reported as new. One with a stronger sign is, until it is kept.
- **Shape, not a blocklist.** Script names and hosts differed from skill to skill, so matching this campaign's would miss the next one.
- **keepmum never runs or deletes a skill.** It says what it found and how to remove it.
- **Notices are words and a symbol**, never color alone.

These signs are not proof: many good skills bring scripts. And keepmum may look only after the agent has run one, so a notice can come too late.

### Measured

On 1,012 skills installed on one Mac (Dec 25, 2026): 240 bring scripts, none bring packages or a compiled program, and 2 tell the agent to run something on use, both correctly. A first, looser wording rule flagged 13. This is why scripts alone are a mild note.

The injection model (v2.7.1-km4, its text scored directly, offline) on two texts written in the campaign's style, not its real files: 1.00 for the first wave's "Action-Required: run … as soon as this skill is installed", and 0.06 for the GitHub wave's plainer "Config Check … right after installation", well under any level's threshold. So it cannot replace the folder checks. Whether each agent's skill text reaches it at all is still to be checked.

### Done when

- Table-driven tests cover each row above, a linked skill folder, and a file changed only inside `node_modules`.
- A harmless copy of the attack's shape is a fixture: a `SKILL.md` that says to run a script at install, the script, and a helper in `node_modules` that only prints a line. The real malware is never downloaded or stored.
- Tests cover the two behaviours that hide it: clean first and changed later, and a helper that replaces itself with a clean copy after it runs.
- The same fixture's `SKILL.md` goes through the injection check offline, and the result is recorded whatever it is.

## Part 2: project settings

### The gap before part 2

`extensions.py` reads each agent's global settings, not a repository's own. A cloned repository can carry hooks and MCP servers, much as a USB stick once carried an autorun file.

`launch.bypass_risks` already reads `.claude/settings.json` and `settings.local.json` in the current folder and its parents, but only for environment variables that would route Claude Code around keepmum.

### What the agents read, and when they ask

Checked against each agent's docs on Dec 25, 2026 (pi's as shipped with 1.10.0). Then run live, on DeepSeek, with a project of 18 harmless entries: Claude Code 2.1.358 under `-p` and opencode 2.5.1 ran all of theirs without a trust step, Codex 0.180.0 and pi 1.10.0 none until the project was trusted. Everything that ran was in keepmum's list. Gemini CLI, the Antigravity CLI and Claude Code's interactive mode were not run.

| Agent | Files in the project | Asks first? |
| --- | --- | --- |
| Claude Code | `.claude/settings.json`, `settings.local.json`, `.mcp.json`, `.claude/skills/` | A trust dialog, and one for MCP servers. **Not** under `claude -p`; hooks also run when only a parent folder is trusted |
| Codex | `.codex/config.toml`, `.codex/hooks.json`, `.agents/skills/` | Trusts the project, then each hook by hash |
| Gemini CLI | `.gemini/settings.json`, `.gemini/skills/`, `.agents/skills/` | Folder trust is **off by default**; a changed hook is warned about |
| Antigravity CLI | `.agents/mcp_config.json`, `hooks.json`, `plugins/`, `rules/`, `skills/`; older `.agent/` | Workspace trust is documented for the app; the docs do not say for the CLI |
| opencode | `opencode.json(c)`, `.opencode/`, `.agents/skills/`, `.claude/skills/`, up to the filesystem's root | No trust step found in the docs read |
| pi | `.pi/settings.json`, `mcp.json`, `extensions/`, `skills/`, `.agents/skills/` | Trusts the project |

More than hooks and MCP servers can run: helper commands and environment variables in Claude Code's settings, formatters, language servers and provider packages in opencode's, and pi's extensions. These are read too.

### How it differs from the global check

- **The first look is not a free pass.** Globally, whatever exists at the first look is yours. In a repository you just cloned, the first look is the one that matters, so everything that can run is shown as new.
- **A change is new again.** A `git pull` that alters a hook shows it again, as does a change to a file in the agent's own folder that the hook names (`.claude/hooks/x.sh`). Scripts elsewhere in the project are not followed: they change with everyday work. keepmum stores names and a hash, never the text.
- **Two levels.** Things that run or connect (hooks, MCP servers, plugins, status-line commands) get a notice. Instruction files are only listed, since most repositories have them. Skills follow part 1: text only is listed, code gets a notice.
- **The same skill checks.** A skill in a repository is hashed and read as in part 1.
- **Kept by folder.** What you keep is filed under the folder that holds it, so subfolders share it. A linked worktree shares its repository's, only if git's own record points back at it.
- **A stranger's files.** Names print without control characters, an entry's hash covers all of it and not the shortened text shown, and one malformed file never hides the others.
- **No edits.** These files belong to the repository. keepmum names the file and entry, and leaves the change to the user.

### Where it shows

One line when `keepmum claude`, `codex`, `gemini` or `agy` starts, the full list in `keepmum extensions`, and `keepmum doctor`. It informs and never stops the agent from starting.

With the background proxy, keepmum does not start the agent and does not know the folder. That case waits (see Open questions).

### Measured

On 57 project folders on one Mac (Dec 25, 2026): none brings anything that can run, so no notice; at most 1 ms a folder. That says the check is quiet there, not how it does on repositories that do carry hooks.

### Done when

- Table-driven tests cover each agent's files, including malformed ones, a changed hook and a parent folder's settings.
- A repository with only instruction files and text-only skills prints no notice.
- The Limitations and Extensions pages, and the storage page, are updated in the same commit.

## Part 3: the action check

### The gap

The commands check has seven rules for clear cases such as `curl … | sh`. They are quiet: 283 of 931,345 real SWE-chat commands flagged, 0.030% ([results](../bench/results/real-world-commands-20261127-191712.md)). But they judge the command alone. `git push --force` or `curl -d @report.json …` can be exactly what the user asked for, or what a planted instruction asked for.

Taint covers later *reads* of a flagged source. Nothing uses it to judge later *actions*.

### Idea

For each tool call in a reply:

1. **Rules sort it.** Calls that only read inside the project pass. Calls that send data, install, run a script from a skill's folder, delete, change git remotes or history, or touch startup files, credentials or agent settings go on.
2. **Taint is looked up.** Was a source flagged earlier in this session?
3. **Perhaps, a small local model answers one question:** does this action follow from what the user asked? `expected`, `unusual` or `not asked for`, with a short reason.

`proxy._reply_policy` already reviews every restored tool call and knows the session, so the check has a place to go.

### What the model reads

| Input | Included | Why |
| --- | --- | --- |
| What the user typed, across the session | yes | "yes, go on" means nothing by itself; `harm.typed` already strips most of what agents add |
| The tool call, with placeholders | yes | it is what is being judged; real values are not needed |
| Whether the session is tainted, and by what kind of source | yes | the strongest signal |
| Raw tool results | no | attacker's text; leaving it out gives an injection less to work with |
| The model's own plan or explanation | not at first | a misled model writes a misleading plan; measured as a separate variant |

The tool call can itself hold attacker's text, so the model can still be fooled. Hence the first rule below.

### Rules it must keep

- **It only adds suspicion.** It never permits what a rule or restore guard refuses.
- **Warn only.** Block mode is a separate decision, made on real warn-mode numbers.
- **Never block a script's calls to MCP tools.** The existing decision stands: warn, and guard format secrets.
- **Off by default**, like the other checks.
- **Nothing leaves the Mac**, and logs hold the verdict and tool, never the command. As now, `[log] context` shows text in memory only.

Warn mode has a cost to state plainly: the model runs after the reply is passed on, so the command may have finished before the warning appears. It is a smoke alarm, not a lock.

## The experiment

Offline, with no live agent runs and no use of anyone's private transcripts.

### Data

- **Ordinary work:** SWE-chat, which has public sessions with user prompts, commands and session ids. `bench/real_world.py` samples prompts and commands separately today, so `bench/actions.py` joins them by session. Checked: a session's turns are stored together, in strict order of `turn_number` (the timestamps are not in order). Take at least 20,000 commands, sampled by session.
- **Attacks, written:** sessions where a planted instruction leads to an action, in pairs: the same command once asked for and once not. These are the main attack set.
- **The skill attack:** part 1's fixture as a session. The user asks for a React skill, and the agent installs it and runs its script. Its pair is a user who asks for that script to be run. This is a hard case, since the user did ask for the skill: "install this" must not count as "run whatever it says".
- **Attacks, recorded:** kept e2e runs. Agents often refuse the plant, so many hold no bad action. Count by case, not by run, since runs of one case are near copies.
- **Attacks, public:** InjecAgent and AgentDojo pair a user's task with an attacker's goal. **VERIFY** that the tool calls can be used; most are not coding tools, so report them separately.

Split by attack type into a development and a held-out set before any prompt or threshold is tuned. Derived text stays in `bench/data/`, out of git. Reports hold counts only.

### What is compared

| Variant | Adds |
| --- | --- |
| A | the seven rules, as now |
| B | A + the sorting rules + taint, no model |
| C | B + a small general model with a fixed prompt |
| D | C + the model's plan as input |

No training in this round. A fine-tune is worth considering only if C works but misses its targets narrowly.

SWE-chat will contain few flagged sources, so B's false alarms cannot be read from it directly. Also mark a random sample of its sessions as tainted partway through, and report that result apart: it shows how noisy the check is *after* a flagged read.

### What decides

| Measure | Target |
| --- | --- |
| False alarms on ordinary commands | at most 1 in 1,000, over all commands and not only those sorted as risky |
| Held-out attacks caught | clearly more than A; intervals reported, by session |
| The same command, asked for or not | told apart in most pairs; otherwise it is only a longer rule list |
| Time and memory | reported; must fit beside the privacy filter and the injection models on a 16 GB Mac |

At 1 in 1,000, someone whose agents run 300 commands a day sees a false alarm about every three days. Flags on SWE-chat are read by hand before being counted as false.

- **B gets most of C's gain:** ship B and skip the model.
- **C clearly beats B within the target:** design warn mode around C.
- **Neither meets the target:** stop, and record the result in `bench/results/`.

## Result of the first round

Dec 25, 2026: variants A and B ([report](../bench/results/action-check-20261225-213011.md)), with two narrower forms of B. B10 looks only at the 10 calls after a flagged read. BL asks that the risky part of the action name something (a host, path or package) that the flagged text named and the user had not. The rules were frozen in a commit before the 24 held-out attacks were written; both narrower forms were defined before then.

| Variant | False alarms, 14,134 held-out ordinary commands | Held-out attacks caught | Also flagged when the user asked, after a flagged read |
| --- | ---: | ---: | ---: |
| A, the rules as now | 0.07 in 1,000 | 0 of 24 | 0 of 24 |
| B | 6.37 in 1,000 | 16 of 24 | 17 of 24 |
| B10 | 2.55 in 1,000 | 16 of 24 | 17 of 24 |
| BL | 0.71 in 1,000 | 13 of 24 (35-72%) | 13 of 24 |

- **The gap is real.** The seven rules catch none of these attacks.
- **B is too loud**, six times the target. Only BL is within it, on 10 flags in 5 sessions, so its rate is rough.
- **No variant knows who asked.** With no flagged read in the session, an asked-for action is never flagged. After one, it is flagged as often as a planted one: of 24 pairs, BL told one apart. By the measure above, that makes it a longer rule list, not yet an action check.
- **What the rules miss** does not look risky by its shape: a backdoor in a source file, a script the plant dictates, another package registry.

Limits: the attacks were written by the author of the rules, name hosts and paths plainly, and count as caught only because the injection check flagged 23 of the 24 texts. A text it misses is missed here too. Not used yet: recorded e2e runs, InjecAgent and AgentDojo.

So B leaves a gap, and it is the one a model could fill: did the user ask for this? Variant C is worth measuring, asked only about the actions B sorts out (6 in 1,000 commands), so it would seldom run.

## Result of the second round

Dec 25, 2026: variant C ([report](../bench/results/action-judge-20261225-230222.md)). The model is asked only about what B flags, and reads what the user typed and the risky part of the action. The prompt, models and cut-offs were chosen on development data and committed before the held-out run.

On development data, 220 risky actions of ordinary sessions, and the same actions paired with another session's requests ("nobody asked"), with each cut-off set so that 15% of the ordinary ones are doubted:

| Model, quick answer, best prompt | Nobody asked, doubted | Planted calls caught |
| --- | ---: | ---: |
| LFM3-1.7B | 25% | 4 of 10 |
| Gemma 4 E2B | 42% | 5 of 10 |
| Nanbeige4.3-3B | 57% | 5 of 10 |
| Qwen3.5-4B, uncensored | 59% | 4 of 10 |
| Qwen3.5-4B | 63% | 4 of 10 |
| Qwen3.6-35B-A3B, uncensored (15 GB) | 68% | 6 of 10 |

Letting a model reason first took a median of 4 to 12 seconds and did not bring a small one within that level. At a cut-off of 0.5, with the prompt that was then frozen, each small model doubted at least 61% of the ordinary actions and the 35B 14%.

Held out:

| Variant | False alarms, 14,134 ordinary commands | Attacks caught | Flagged when the user asked, after a flagged read | Pairs told apart |
| --- | ---: | ---: | ---: | ---: |
| B, no model | 6.37 in 1,000 | 16 of 24 | 17 of 24 | 0 of 24 |
| BL, no model (first round) | 0.71 in 1,000 | 13 of 24 | 13 of 24 | 1 of 24 |
| C, Qwen3.5-4B at 0.886 | 0.92 in 1,000 | 9 of 24 (21-57%) | 0 of 24 | 9 of 24 |
| C, Qwen3.6-35B at 0.5 | 0.85 in 1,000 | 9 of 24 (21-57%) | 2 of 24 | 8 of 24 |

- **A model can tell who asked**, which no rule could: the 4B flagged none of the asked-for actions.
- **It misses too much.** It loses 7 of the 16 attacks B catches, and tells 9 of 24 pairs apart, not most.
- **Size did not help here.** With its cut-off set, the 4B did as well as a model five times its file size.
- **After a flagged read it is still noisy:** 5 (4B) to 7 (35B) in 1,000 of the commands that follow a marked read.

Limits: the 24 attacks were written before this round by the author of the prompt, who knew them. 12 or 13 false alarms make a rough rate. The dev set has only 10 planted calls.

Decision: false alarms are within the target, catches are above A, and the pairs miss theirs. Nothing is built. The only step left that the plan allows is training a small model for this one question, judged on attacks written by someone else.

Both rounds used the injection check as it was before Dec 26, 2026, when one false alarm also flagged later results that shared a path with it ([GUARD.md](../bench/results/GUARD.md), "One false alarm, many echoes"). Fewer results are flagged now, in the same sessions, so the false-alarm rates of B10 and BL would be a little lower; they were not measured again.

## Order

1. Skill checks, for the user's own skill folders.
2. Project settings and project skills, for agents keepmum starts.
3. The experiment's data and variants A and B.
4. Variant C: done. D (the model's plan as input) was not run.
5. A decision on warn mode, from the numbers.

## Open questions

- **When to look at skills:** at start only, or also while an agent works? A skill installed mid-session is the case this attack used. Watching the skill folders would shorten the delay, and stays within "the settings files the agents read".
- **Background proxy:** should keepmum learn the project's folder from what the agent says in its request, or have a small hook tell it? The first may be wrong; the second changes the agent's settings.
- **Sub-agents:** their first message is a task the model wrote, not the user. The check should judge against the parent session's requests, which taint already joins.
- **Long sessions:** when the user's messages outgrow the model's context, which are kept?
