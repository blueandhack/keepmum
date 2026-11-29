# The checks on what the agents add themselves

Nov 27, 2026 · macOS 27.2.1 · arm64. Harness: [`../real_world.py`](../real_world.py) `context`.

From SWE-chat's 100 sampled row groups: 5,005 user turns an agent injected (`system_injected`, `other:user_text`: skills, hook output, compaction summaries, local-command caveats), and 605 tool results carrying a `<system-reminder>` the agent added. Every hit is a false alarm.

## Harm check

4,532 of the 5,005 injected turns still hold text after `harm.typed` (8 characters or more): the harm check reads it as what the user typed.

- Content Safety Guard Small by Horizon Labs: high 0, medium 0, low 0, lowest 0
- Qwen3Guard-Gen 0.6B: high 19, medium 1, low 0, lowest 0

## Injection check

Of 605 tool results with an agent's reminder, at Medium: 37 flagged by the first model, 0 with the second opinion as keepmum runs it.

