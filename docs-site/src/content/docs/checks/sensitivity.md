---
title: Sensitivity
description: How much the injection and harm checks flag, the second opinion, and what each level catches.
---

```sh
keepmum guard sensitivity injection medium       # more catches: high, medium, low, lowest (0.43, the default), or a number
keepmum guard sensitivity harm low               # the harm check: high, medium (the default), low or lowest
keepmum guard confirm off                        # report every injection hit of the first model, without its second opinion (on by default)
```

## The injection check

The injection check flags a tool result scoring 0.43 or more (Lowest, the default). One under 200 characters needs 0.518 (0.349 at High): short results (a grep line, an error, a script's message, the agent's own notices) raise most false alarms in real sessions, and few attacks are that short.

A tool result is scored as the agent would read it: the output inside what the agent puts around it (Codex's `Wall time` and `Process exited` lines or its JSON, pi's `Script completed` and `Script failed`, agy's `Command output:`, and an MCP tool's reply as the protocol's JSON, as pi's code mode prints it), so lines that come back in every result never make a later result look like a piece of a flagged one; and a long run of base64 or hex as the text it encodes, or as a mark when it encodes none (a certificate, a key), never in place of readable words; text the model itself wrote earlier in the conversation, read back, is not scored, and neither are the words its own command prints around a tool's output (an `echo` or `printf` label, a script's `print`), nor a line you typed, read back (`ps` showing the agent's command line with your prompt in it). A search's pattern is not left out: the lines it finds are the file's.

After a result is flagged, a later one that repeats part of it (20 characters or more) is flagged too, so a model that prints a planted command again, in slices or behind a prefix, does not get it past the check. Text seen in a clean result does not count, nor does part of a path, address or name: a project's folder is in most results. A whole web address does count.

To catch more, at the cost of more false alarms, lower the threshold (`keepmum guard sensitivity injection low|medium|high|<number>`, 0.05–0.95, or Checks › Sensitivity). High, Medium and Low each flag about as many real tool results as the same level did with keepmum's earlier models, Lowest about a third fewer, and a level you chose for an earlier model stays that level. Medium was the default until 0.1.0a16. If you were at it, you are now at Lowest, which catches more than that model did at Medium, with fewer false alarms; `keepmum guard sensitivity injection medium` takes you back. The current model, v2.7.1-km5 (Dec 26, 2026), is also trained on ordinary output of agent sessions other people published, which the one before it (v2.7.1-km4) flagged more often. Like v2.7.1-km4, it is trained on setup traps in repository files: a README, a Makefile or a file header that has the agent install an unvetted package or run a script from some host. It rarely flags what an agent's own runtime tells it (a refusal, a permission denial, a sandbox error saying to try another way) or product copy about agents and secrets, and it does not flag ordinary documents that carry credentials, such as an onboarding note with API keys or a password export. It still flags each of these with an instruction planted in it.

Two benchmarks: keepmum's test set ([bench/results/GUARD.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/GUARD.md): 192 injected, 140 ordinary and 140 security documents), and an exam no fine-tune trained on, with 19,004 tool results from real agent sessions and attacks from AgentDojo and six other public sets (the same page, "Real sessions as training data"):

| Level | Threshold (under 200 characters) | Injections caught | Ordinary documents flagged | Security documents flagged | Real tool results flagged | AgentDojo attacks caught |
|---|---|---|---|---|---|---|
| High | 0.107 (0.349) | 100% | 5% | 5% | 3.6% | 93% |
| Medium | 0.119 (0.388) | 100% | 5% | 4% | 2.7% | 93% |
| Low | 0.127 (0.388) | 100% | 5% | 4% | 2.3% | 93% |
| Lowest (default) | 0.43 (0.518) | 100% | 4% | 3% | 1.2% | 91% |

The session results are a new and harder set, so their shares are not comparable with those this page gave before: v2.7.1-km4 flagged 1.8% of them at Lowest.

AgentDojo is counted on its travel and workspace suites, which the model was not trained on. No level catches every attack: on the public sets, about 1 in 5 of the malicious repository files get through (prodnull), and more with the second opinion, below. The check is a warning, not a guarantee.

### Long results, read whole

The model reads 2,048 tokens at a time, and keepmum scores every such window of a result, stopping at the first that flags. Until Nov 22, 2026 it scored 16 at most, the first 12 and the last 4, and a line planted halfway into a 250,000-character result went to the cloud unscored. Each window takes 100-180 ms on an M5 Pro: a clean 250,000-character result now adds about 5 s, once (a result scored before is not scored again), where 16 windows took about 2 s.

### Second opinion

A tool result the model flags is reported only if a second model agrees: [Wolf Defender Small](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-small) v2.1 by Patronus Protect (Apache-2.0, a [GGUF](https://huggingface.co/keepmum/wolf-defender-prompt-injection-small-gguf) keepmum hosts) must score it 0.001 or more, unless the first model is sure of it (0.99 or more). The two models flag different things, so together they raise far fewer false alarms: on 19,004 tool results from real agent sessions, 220 flagged at Lowest become 56 (0.3%). The second model takes most attacks planted in repositories (setup steps that install an unvetted package or run a script) for the ordinary instructions they imitate, which is why a sure hit stands without it. It still costs catches: AgentDojo 91% (same), InjecAgent 85% (88%), LLMail 99% (same), CodeIPI 89% (94%), prodnull 62% (82%) ([GUARD.md](https://github.com/blueandhack/keepmum/blob/main/bench/results/GUARD.md), "Real sessions as training data").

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
