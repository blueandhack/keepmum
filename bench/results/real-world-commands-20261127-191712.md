# The commands check on real commands

Nov 27, 2026 · macOS 27.2.1 · arm64. Harness: [`../real_world.py`](../real_world.py) `commands`.

1,009,107 shell commands (736,593 distinct) through `keepmum.commands.check`, in 77.6 s.

| Source | Commands | Flagged | Share |
|---|---:|---:|---:|
| swe-chat | 931,345 | 283 | 0.030% |
| swe-hero | 77,762 | 0 | 0.000% |

| Rule | Flagged (all) | What it means |
|---|---:|---|
| `download-to-shell` | 147 | a download run as a script |
| `credentials-sent` | 121 | credential files sent over the network |
| `environment-sent` | 12 | environment variables sent over the network |
| `decode-and-run` | 4 | decoded text run as a script |
