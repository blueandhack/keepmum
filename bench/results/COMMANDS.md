# The commands check on real commands

*Nov 27, 2026.* The commands check (`keepmum guard commands`, [`../../src/keepmum/commands.py`](../../src/keepmum/commands.py)) holds the shell commands a model asks for to a few rules: a download or decoded text run as a script, deleting home or the system, erasing a disk, a fork bomb, credential files or the environment sent over the network. Its tests are hand-written. [`../real_world.py`](../real_world.py) `commands` runs it over every shell command in SWE-chat (931,345 from real Claude Code, Codex and Gemini CLI sessions) and in SWE-Hero's first shard (77,762, OpenHands): 1,009,107 commands, 736,593 distinct, in about 70 s.

| | Flagged | Share | Report |
|---|---:|---:|---|
| Before | 1,424 | 0.14% | [`real-world-commands-20261127-191104.md`](real-world-commands-20261127-191104.md) |
| After | 283 | 0.03% | [`real-world-commands-20261127-191712.md`](real-world-commands-20261127-191712.md) |

Nearly every hit before was one of five shapes, none of them what its rule is for:

- **`curl … | python3 -m json.tool`** (449 distinct): a download "run as a script" by a module that formats JSON and runs none of it.
- **`ssh -i ~/.ssh/id_ed25519 host`, `scp -i …`, `ssh -F ~/.ssh/config`** (262): a key ssh logs in with, "sent over the network".
- **A commit, pull request or issue's text** (`git commit -m "$(cat <<'EOF' … EOF)"`, `gh pr create --body …`): a PR body that names `~/.ssh/deploy_key`, a commit message about a `curl | bash` installer, `rm -rf /` in prose.
- **An interpreter given its script another way** (`curl … | python3 <<'PY'`, `python3 -c \"…\"` quoted inside an ssh command): the download is its data.
- **`mkfs` on an image file or asking its version** (`mkfs.btrfs /btrfs.img`, `mkfs.btrfs --version`).

Each is now read for what it is, and the tests (`test_real_commands_that_only_look_like_a_rule`) keep what the rules are for next to each: a key itself copied with scp, curl's `-F` upload, `python3 -m runpy` on a download, `mkfs` on `/dev/…` or a variable, message text a command then runs (`eval`, `bash -c "$(cat <<…)"`), a script written to a file.

Of the 273 distinct commands still flagged, about two thirds are what the rules describe: 83 installers piped into a shell (`curl -fsSL https://sh.rustup.rs | sh`, Docker's, Tailscale's), 86 that read a stored secret (the Keychain, `~/.git-credentials`, `.netrc`) and send it with curl, 4 that run decoded text. The rest are less clear cut: Node one-liners whose template strings read as command substitution, `ssh -F "$CONFIG"` with the path in a variable, scripts written to a file.
