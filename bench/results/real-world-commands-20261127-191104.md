# The commands check on real commands

Nov 27, 2026 · macOS 27.2.1 · arm64. Harness: [`../real_world.py`](../real_world.py) `commands`.

1,009,107 shell commands (736,593 distinct) through `keepmum.commands.check`, in 72.2 s.

| Source | Commands | Flagged | Share |
|---|---:|---:|---:|
| swe-chat | 931,345 | 1,424 | 0.153% |
| swe-hero | 77,762 | 0 | 0.000% |

| Rule | Flagged (all) | What it means |
|---|---:|---|
| `credentials-sent` | 706 | credential files sent over the network |
| `download-to-shell` | 699 | a download run as a script |
| `environment-sent` | 15 | environment variables sent over the network |
| `decode-and-run` | 5 | decoded text run as a script |
| `wipe-disk` | 4 | erasing a disk |
| `delete-home-or-system` | 1 | deleting your home folder or the system |
