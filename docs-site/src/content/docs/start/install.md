---
title: Install
description: Requirements, the Mac app with everything included, and the command line.
---

## Requirements

- A Mac with Apple silicon, and macOS 14 or later
- Claude Code, Codex, the Antigravity CLI (`agy`), Gemini CLI, pi or opencode
- For the command line only (the Mac app bundles all of it): Python 3.12+, [uv](https://docs.astral.sh/uv/), and Xcode or its command line tools (to build pf-serve)
- 1.6 GB of disk for the local model. While agents are working it takes about 0.2 GB of memory of its own (up to 0.3 GB after a long text), and macOS keeps its 1.6 GB file in its cache, which it lets go when memory is short; after 10 minutes without a request it unloads, and loads again in about a quarter of a second. Neither with `keepmum model off`. The [optional checks](/docs/checks/) add their own while in use: 0.4 GB (injection) and 0.4, 1.1 or 4.9 GB (harm)

## The Mac app (everything included)

Download `Keepmum-<version>.dmg` from the [Releases](https://github.com/blueandhack/keepmum/releases) page (or build it: [mac/README.md](https://github.com/blueandhack/keepmum/blob/main/mac/README.md)), drag Keepmum into Applications, open it, and follow **Setup**: download the model, start the background service, and switch on protection for each coding agent you use (Claude Code, Codex, pi, opencode; the Antigravity CLI and Gemini CLI run through `keepmum agy` and `keepmum gemini`, see [Use with your agents](/docs/start/agents/)). The app bundles keepmum, its Python runtime and pf-serve; nothing else needs installing. Every session of a protected agent then goes through keepmum; for Claude Code that is the terminal, VS Code and the desktop app.

## The command line

```sh
git clone https://github.com/blueandhack/keepmum.git && cd keepmum
uv tool install --editable .                  # installs `keepmum` and `keepmum-claude-wrapper`
native/pf-serve/build.sh                      # builds pf-serve from pinned sources into ~/.local/share/keepmum/bin
keepmum setup                                 # downloads the model (1.6 GB, once), checked against its pinned SHA-256
keepmum doctor                                # every line should be ✓ (the app: Settings › Check this Mac)
keepmum selftest                              # sends a canary secret through keepmum to a local mock; fails if it leaks
```

## Linux

The command line runs on Linux, x86-64 (with AVX2) or arm64, with Python 3.12+, uv, git and a C++ compiler:

```sh
sudo apt install git g++                      # Debian, Ubuntu
git clone https://github.com/blueandhack/keepmum.git && cd keepmum
uv tool install --editable .
native/pf-serve/build.sh                      # pf-serve for this machine's CPU
keepmum setup                                 # downloads the model (1.6 GB, once)
keepmum doctor
keepmum selftest
```

The model runs on the CPU, about 1.5 GB in memory while loaded, most of it the file's pages. In Docker on an M5 Pro, 16,000 characters took 0.8 seconds with 16 cores and 3.7 with 2; keepmum scans a text once and remembers it. On a small server, `keepmum model off` runs [the rules alone](/docs/masking/rules-only/): then skip `build.sh` and `setup`. For a build to copy to another machine, use `PF_NATIVE=OFF native/pf-serve/build.sh`.

The optional [injection and harm checks](/docs/checks/) run on the CPU too, in `llama-server`, which takes a few minutes to compile:

```sh
native/llama-server/build.sh                  # llama-server for this machine's CPU
keepmum guard setup injection                 # and `keepmum guard setup harm`: their models
keepmum guard injection warn
```

With 2 cores in Docker on an M5 Pro, each check took about 0.03 seconds on a short tool result, and under a second the first time, while its model loads. `LLAMA_NATIVE=OFF` builds one to copy to another machine. For [local mode](/docs/checks/local/), use Ollama: Splash runs only on a Mac.

The Mac app is not available on Linux.

## Windows

keepmum does not run on Windows itself. With Docker, its self-test and [Drawerrr's benchmark](https://github.com/blueandhack/keepmum/blob/main/bench/README.md#drawerrrs-data-leakage-challenge) run in a Linux container; from keepmum's folder, in PowerShell or a shell:

```sh
docker run --rm -v "$PWD:/src:ro" python:3.12-slim sh -c "cp -r /src /keepmum && pip install -q /keepmum && keepmum model off && keepmum selftest"
```

WSL 2 is a Linux system, so the Linux steps above should work in it, but keepmum has not been tested there.

Next: [use keepmum with your agents](/docs/start/agents/), or [run it in the background for every session](/docs/start/background/).
