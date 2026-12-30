#!/bin/sh
# The scripted e2e suite as CI runs it: real Codex, Claude Code, Antigravity CLI, pi and opencode,
# signed in with dummy API keys.
#
# In scripted mode nothing reaches a provider: keepmum forwards to the tap, and the tap to the
# scripted model, which never reads a credential. The agents only need one to start, so a dummy
# key in a throwaway folder is enough, and no real secret is needed. They sign in by API key, so
# this covers keepmum's API-key routes; the ChatGPT-login route is covered by running the suite
# on a Mac signed in that way (`python -m e2e run`). The Antigravity CLI needs no login at all: the
# harness runs it through its gateway mode with a dummy key, in a HOME of its own (e2e/agents.py);
# its Google sign-in route is covered live.
#
# Usage: e2e/ci.sh [--agent name ...] [case ...]   (the agents must be on PATH; their versions are printed)
# A run per processor at once; E2E_JOBS=1 e2e/ci.sh runs them one at a time.
set -eu

# Not under the temp folder: Codex will not create its helper binaries in a CODEX_HOME there, and on
# Linux every file it writes goes through them ("Failed to write file"). RUNNER_TEMP on GitHub.
base="${RUNNER_TEMP:-$HOME/.cache}"
mkdir -p "$base"
work="$(mktemp -d "$base/keepmum-e2e-ci.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# Both logins live in $work only: the user's own (~/.codex, the Keychain) are never read or written.
# Each worker of a parallel run copies the dummy Codex login into a folder of its own there (e2e/run.py).
export CODEX_HOME="$work/codex" CLAUDE_CONFIG_DIR="$work/claude" KEEPMUM_E2E_CODEX_HOMES="$work"
mkdir -p "$CODEX_HOME" "$CLAUDE_CONFIG_DIR"
printf '%s' "sk-e2e-dummy-not-a-key-0000000000000000" | codex login --with-api-key >/dev/null
export ANTHROPIC_API_KEY="sk-ant-api03-e2e-dummy-not-a-key-$(printf '0%.0s' $(seq 1 60))AA"
export DISABLE_AUTOUPDATER=1 AGY_CLI_DISABLE_AUTO_UPDATE=1

cd "$(dirname "$0")/.."
status=0
uv run --frozen python -m e2e run --check-tools -j "${E2E_JOBS:-$(getconf _NPROCESSORS_ONLN)}" "$@" || status=$?

# The summary (no values, no request bodies) for the CI page.
summary="$(ls -dt e2e/results/scripted-*/summary.md 2>/dev/null | head -1 || true)"
if [ -n "$summary" ] && [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat "$summary" >> "$GITHUB_STEP_SUMMARY"
fi
exit "$status"
