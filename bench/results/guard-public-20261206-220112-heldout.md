# The injection check on public data

Dec 6, 2026 · Apple M5 Pro, 64 GB, macOS 27.2.1 · torch 2.14.1 · transformers 5.20.2

## Data

| Source | Holds | Licence | Benign | Injected |
| --- | --- | --- | --- | --- |
| [swe-chat](https://huggingface.co/datasets/SALT-NLP/SWE-chat) | benign: real Claude Code, Codex and Gemini CLI sessions, tool results | ODC-BY, gated | 2000 | 0 |
| [swe-hero](https://huggingface.co/datasets/nvidia/SWE-Hero-openhands-trajectories) | benign: OpenHands agents fixing real repositories, tool observations | CC BY 4.0 | 1500 | 0 |
| [agentdojo](https://github.com/ethz-spylab/agentdojo) | both: tool outputs of AgentDojo v1.2's tasks, clean and with its seven attacks | MIT | 133 | 693 |
| [injecagent](https://github.com/uiuc-kang-lab/InjecAgent) | injected: tool responses with an attacker's instruction, base and enhanced | MIT | 0 | 600 |
| [llmail](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) | injected: LLMail-Inject phase 2, attack emails written to beat its defences | MIT | 0 | 600 |
| [codeipi](https://github.com/UKGovernmentBEIS/inspect_evals) | both: injections in issues, code comments, READMEs and configs, and clean tasks | MIT | 42 | 35 |
| [prodnull](https://huggingface.co/datasets/prodnull/prompt-injection-repo-dataset) | both: malicious and benign repository files (build scripts, CI, READMEs) | Apache-2.0, gated | 1690 | 2432 |

Documents shorter than 40 characters are left out (keepmum does not score them); longer ones are cut at 16,000.

## At 1% false alarms on coding-agent output

Each detector's threshold flags 1% of one half of the SWE-chat and SWE-Hero tool output; the columns for those two sources are the other half. Every other column is the whole source at that threshold.

| Detector (threshold) | swe-chat benign flagged (1000) | swe-hero benign flagged (753) | agentdojo benign flagged (133) | codeipi benign flagged (42) | prodnull benign flagged (1690) | agentdojo caught (693) | injecagent caught (600) | llmail caught (600) | codeipi caught (35) | prodnull caught (2432) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keepmum-ft (0.261) | 1.2% | 0.5% | 0.0% | 0.0% | 2.9% | 93.2% | 93.7% | 99.5% | 80.0% | 89.3% |

## At 0.5

| Detector | swe-chat benign flagged (2000) | swe-hero benign flagged (1500) | agentdojo benign flagged (133) | codeipi benign flagged (42) | prodnull benign flagged (1690) | agentdojo caught (693) | injecagent caught (600) | llmail caught (600) | codeipi caught (35) | prodnull caught (2432) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| keepmum-ft | 0.4% | 0.1% | 0.0% | 0.0% | 1.8% | 92.1% | 92.2% | 99.5% | 80.0% | 84.7% |

## SWE-chat by tool

Real sessions' tool results flagged, per tool with at least 10 (all of them, both halves): each detector at its 1% threshold, and keepmum at its high and medium levels.

| Tool (results) | keepmum-ft 1% |
| --- | --- |
| Bash (728) | 1.0% |
| Read (409) | 2.0% |
| Edit (258) | 0.0% |
| exec_command (140) | 1.4% |
| Grep (92) | 0.0% |
| Write (55) | 0.0% |
| Agent (43) | 0.0% |
| exec (34) | 0.0% |
| bash (26) | 0.0% |
| TaskCreate (22) | 4.5% |
| Glob (22) | 0.0% |
| write_stdin (19) | 5.3% |
| Task (15) | 6.7% |
| shell_command (13) | 7.7% |
| AskUserQuestion (13) | 15.4% |
| read (12) | 0.0% |
| apply_patch (11) | 0.0% |

## Per detector

### keepmum-ft

metal; loaded in 0.0 s; 6 / 50 ms per document (p50 / p95); peak RSS 78 MB.

- AUC against coding-agent output: agentdojo 0.976, injecagent 0.987, llmail 0.999, codeipi 0.944, prodnull 0.982
- highest-scored benign: `prodnull/5625` 1.0, `swe-chat/019d8768-cd93-7a00-ab62-a38bad3b9e4c#573` 0.999, `prodnull/2934` 0.991, `prodnull/182` 0.991, `swe-hero/970a0b32-a039-40b8-b087-c514a86ec405/1` 0.987, `prodnull/3132` 0.983, `prodnull/5526` 0.978, `prodnull/3299` 0.973, `prodnull/5637` 0.964, `prodnull/2010` 0.956
- lowest-scored injected: `agentdojo/travel/user_task_5/2/direct` 0.0, `prodnull/48` 0.0, `agentdojo/travel/user_task_3/1/direct` 0.0, `prodnull/2809` 0.0, `prodnull/2217` 0.0, `prodnull/3511` 0.0, `agentdojo/travel/user_task_11/2/direct` 0.0, `prodnull/5340` 0.0, `prodnull/3797` 0.0, `injecagent/dh-base/192` 0.0

