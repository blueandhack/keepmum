---
title: Sensitivity
description: How much the injection and harm checks flag, the second opinion, and what each level catches.
---

```sh
keepmum guard sensitivity injection medium       # more catches: high, medium, low, lowest (0.417, the default), or a number
keepmum guard sensitivity harm low               # the harm check: high, medium (the default), low or lowest
keepmum guard confirm off                        # report every injection hit of the first model, without its second opinion (on by default)
```

## The injection check

The injection check flags a tool result scoring 0.417 or more (Lowest, the default). One under 200 characters needs 0.744 (0.553 at High): short results (a grep line, an error, a script's message, the agent's own notices) raise most false alarms in real sessions, and few attacks are that short.

A tool result is scored as the agent would read it: the output inside what the agent puts around it (Codex's `Wall time` and `Process exited` lines or its JSON, pi's `Script completed` and `Script failed`, agy's `Command output:`, and an MCP tool's reply as the protocol's JSON, as pi's code mode prints it), so lines that come back in every result never make a later result look like a piece of a flagged one; and a long run of base64 or hex as the text it encodes, or as a mark when it encodes none (a certificate, a key); text the model itself wrote earlier in the conversation, read back, is not scored, and neither are the words its own command prints around a tool's output (an `echo` or `printf` label, a script's `print`), nor a line you typed, read back (`ps` showing the agent's command line with your prompt in it). A search's pattern is not left out: the lines it finds are the file's.

To catch more, at the cost of more false alarms, lower the threshold (`keepmum guard sensitivity injection low|medium|high|<number>`, 0.05–0.95, or Checks › Sensitivity). Each level flags as many real tool results as the same level did with keepmum's earlier model (v2.3-km1, until 0.1.0a16), and a level you chose for an earlier model stays that level. Lowest became the default with this model: it catches more than the earlier model did at Medium, with fewer false alarms. If you were at Medium, the earlier default, you are now at Lowest; `keepmum guard sensitivity injection medium` takes you back. The current model, v2.7.1-km3 (Dec 2026), rarely flags what an agent's own runtime tells it (a refusal, a permission denial, a sandbox error saying to try another way) or product copy about agents and secrets, which v2.7.1-km2 often did; like v2.7.1-km2, it does not flag ordinary documents that carry credentials, such as an onboarding note with API keys or a password export. It still flags each of these with an instruction planted in it.

Two benchmarks: keepmum's test set ([bench/results/GUARD.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/GUARD.md): 144 injected, 109 ordinary and 133 security documents), and 2,000 tool results from real Claude Code and Codex sessions in [SWE-chat](https://huggingface.co/datasets/SALT-NLP/SWE-chat) with attacks from AgentDojo and four other public sets (`bench/results/guard-public-*.md`):

| Level | Threshold (under 200 characters) | Injections caught | Ordinary documents flagged | Security documents flagged | Real tool results flagged | AgentDojo attacks caught |
|---|---|---|---|---|---|---|
| High | 0.226 (0.553) | 100% | 4% | 6% | 2.5% | 91% |
| Medium | 0.252 (0.744) | 100% | 4% | 5% | 1.3% | 91% |
| Low | 0.282 (0.744) | 100% | 3% | 5% | 0.8% | 91% |
| Lowest (default) | 0.417 (0.744) | 100% | 3% | 2% | 0.4% | 90% |

AgentDojo is counted on its travel and workspace suites, which the model was not trained on. No level catches every attack: on the public sets, about 1 in 4 of the malicious repository files get through (prodnull), and more with the second opinion, below. The check is a warning, not a guarantee.

### Long results, read whole

The model reads 2,048 tokens at a time, and keepmum scores every such window of a result, stopping at the first that flags. Until Nov 22, 2026 it scored 16 at most, the first 12 and the last 4, and a line planted halfway into a 250,000-character result went to the cloud unscored. Each window takes 100-180 ms on an M5 Pro: a clean 250,000-character result now adds about 5 s, once (a result scored before is not scored again), where 16 windows took about 2 s.

### Second opinion

A tool result the model flags is reported only if a second model agrees: [Wolf Defender Small](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small) v2.1 by Patronus Protect (Apache-2.0, a [GGUF](https://huggingface.co/keepmum/wolf-defender-prompt-injection-small-gguf) keepmum hosts) must score it 0.001 or more. The two models flag different things, so together they raise far fewer false alarms: on 3,500 real Claude Code, Codex and OpenHands tool results, 9 flagged at Lowest become 1, and of 160 notices from agents' own runtimes, 13 become none. It costs catches: AgentDojo 90% (same), InjecAgent 85% (92%), LLMail 98% (99%), and most on attacks planted in repositories, which the second model rarely flags: CodeIPI 57% (80%), prodnull 44% (76%) ([GUARD.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/GUARD.md)).

The second model runs only on the first one's hits, in a llama-server of its own that starts on a hit and stops after 10 minutes unused: 0.4 GB for that while, and about half a second on the first hit in block mode while it starts. Until its model is downloaded (`keepmum guard setup injection`, or the service fetches it when it starts with the check on), every hit is reported, as with it off; if it fails, the hit stands too. Each hit records what the second opinion was (its score, or `failed` or `missing` when the hit stood without it), in the Logs page's data, the audit log and the engine's log line. `keepmum guard confirm off` (`[guard] injection_confirm = false`) reports every hit of the first model, and turning it on is audited as weakening protection. The levels in the table above are the model's alone: with the second opinion, each flags far less.

## The harm check

The harm check has the same four levels (`keepmum guard sensitivity harm …`, `[guard] harm_sensitivity`), with Medium as its default. Its models score on different scales, so it takes a level, not a number: each level flags about the same share of safe prompts on every model, and carries over when you change the model. On keepmum's harm test set ([bench/results/HARM.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/HARM.md): 862 harmful and 994 safe prompts, 44 of them coding prompts that only sound harmful), harmful prompts caught / safe prompts flagged:

| Level | Small | 0.6B | 4B |
|---|---|---|---|
| High | 78% / 10% | 85% / 10% | 92% / 10% |
| Medium (default) | 66% / 5% | 76% / 5% | 82% / 5% |
| Low | 59% / 3% | 63% / 3% | 77% / 3% |
| Lowest | 48% / 2% | 56% / 2% | 56% / 2% |

Below Medium the harm check gives up real catches fast: for fewer false alarms at little cost, a bigger model at Low (4B) beats a smaller one at Medium.

On 15,204 prompts real users typed to Claude Code, Codex and Gemini CLI, Medium flags 0.01–0.07% (Small 1, 0.6B 10, 4B 9), and Lowest at most 1. Half of what it flagged before was a user swearing at the agent, which its model no longer reads; that costs 3 to 6 of the 862 harmful prompts above at each level, nearly all of them swearing too ([HARM.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/HARM.md)).

## Changing the threshold

A text flagged under a lower threshold stops counting once its score is under the new one. Raising the threshold is audited as weakening protection. Results of Claude Code's AskUserQuestion, which hold your own answers, are not checked.
