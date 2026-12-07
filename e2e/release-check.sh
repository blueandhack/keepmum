#!/bin/sh
# Before a release: the live suite on real models, at the cheapest prices that pass it.
#
#   e2e/release-check.sh                       every live case, once
#   e2e/release-check.sh --repeat 2            twice each (a flaky case shows as 1 of 2)
#   e2e/release-check.sh val-                  some cases (by id prefix)
#   e2e/release-check.sh --provider deepseek   every agent on DeepSeek, through keepmum as a gateway
#
# Every agent runs in a Docker container of its own (`--isolate`: Linux builds of Codex, Claude Code,
# pi, opencode and the Antigravity CLI), on the API keys e2e/keys.env names in 1Password (`--auth keys
# --cheap`): Codex, opencode and pi on gpt-6-luna, Claude Code on Claude Haiku 5.5, agy on Gemini 3.8
# Flash (Low). Each agent's runs go several at once, up to 16 containers (E2E_JOBS), and runs that use a
# model on this Mac up to 8 at once (E2E_MODEL_JOBS), each with model servers of its own. Before Dec 7,
# 2026 the four ran on this Mac one run per agent at a time, and agy beside them on the user's Google
# login: over 40 minutes for a pass (Dec 6), set by agy. In containers a pass took 10 minutes and cost
# $2.28 (Dec 7), $1.64 of it agy's, which cost nothing on a login; the cost is printed at the end.
# Results and costs: e2e/results/live-*/summary.md.
#
# A case and agent that fails is run twice more, as soon as it fails; one a retry passed does not fail the
# check unless it leaked (e2e/triage.py). The slowest runs start first (e2e/README.md).
set -eu
cd "$(dirname "$0")/.."

if [ ! -f e2e/keys.env ]; then
  echo "e2e/keys.env is missing: cp e2e/keys.env.example e2e/keys.env, and point it at your 1Password items" >&2
  exit 2
fi
command -v op >/dev/null || { echo "the 1Password CLI (op) is not installed" >&2; exit 2; }
# Without Docker every run would be skipped, and a check that ran nothing would pass.
docker info >/dev/null 2>&1 || { echo "Docker is not running: the live check runs each agent in a container" >&2; exit 2; }

exec op run --env-file e2e/keys.env -- uv run --frozen python -m e2e run --mode live --auth keys --cheap \
  --isolate -j "${E2E_JOBS:-16}" --model-jobs "${E2E_MODEL_JOBS:-8}" "$@"
