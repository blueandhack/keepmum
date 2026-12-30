---
title: Install
description: The Mac app with everything included, one command on Linux, and the command line from source.
---

## Requirements

- A Mac with Apple silicon and macOS 14 or later, or [Linux](#linux) on x86-64 or arm64
- Claude Code, Codex, the Antigravity CLI (`agy`), Gemini CLI, pi or opencode
- To install from source only (the Mac app and the Linux download bundle all of it): Python 3.12+, [uv](https://docs.astral.sh/uv/), and Xcode or its command line tools (to build pf-serve)
- 1.6 GB of disk for the local model. While agents are working it takes about 0.2 GB of memory of its own (up to 0.3 GB after a long text), and macOS keeps its 1.6 GB file in its cache, which it lets go when memory is short; after 10 minutes without a request it unloads, and loads again in about a quarter of a second. Neither with `keepmum model off`. The [optional checks](/docs/checks/) add their own while in use: 0.4 GB (injection) and 0.4, 1.1 or 4.9 GB (harm)

## The Mac app (everything included)

Download `Keepmum-<version>.dmg` from the [Releases](https://github.com/blueandhack/keepmum/releases) page (or build it: [mac/README.md](https://github.com/blueandhack/keepmum/blob/main/mac/README.md)), drag Keepmum into Applications, open it, and follow **Setup**: download the model, start the background service, and switch on protection for each coding agent you use (Claude Code, Codex, pi, opencode; the Antigravity CLI and Gemini CLI run through `keepmum agy` and `keepmum gemini`, see [Use with your agents](/docs/start/agents/)). The app bundles keepmum, its Python runtime and pf-serve; nothing else needs installing. Every session of a protected agent then goes through keepmum; for Claude Code that is the terminal, VS Code and the desktop app.

## The command line on a Mac, from source

```sh
git clone https://github.com/blueandhack/keepmum.git && cd keepmum
uv tool install --editable .                  # installs `keepmum` and `keepmum-claude-wrapper`
native/pf-serve/build.sh                      # builds pf-serve from pinned sources into ~/.local/share/keepmum/bin
keepmum setup                                 # downloads the model (1.6 GB, once), checked against its pinned SHA-256
keepmum doctor                                # every line should be ✓ (the app: Settings › Check this Mac)
keepmum selftest                              # sends a canary secret through keepmum to a local mock; fails if it leaks
```

## Linux

One command, for your user only, without root or a compiler:

```sh
curl -fsSL https://keepmum.app/install.sh | sh
```

It downloads keepmum with its own Python and model runtimes (about 45 MB, checked against its SHA-256), then:

1. downloads the model (1.6 GB, once), checked against its pinned SHA-256;
2. sets up a systemd user service, so keepmum runs now and whenever you log in;
3. turns on protection for Claude Code, Codex, pi and opencode, those that are installed. The Antigravity CLI and Gemini CLI run through `keepmum agy` and `keepmum gemini`.

Then `keepmum doctor` should show ✓ on every line.

It needs an x86-64 processor with AVX2 or an arm64 one, and glibc 2.28 or later: Debian 10, Ubuntu 20.04, Fedora 29, RHEL 8 and what came after. It is tested on Ubuntu 24.04, Debian 12 and Fedora 43. Alpine has no glibc, and is refused.

Options go after `sh -s --`, for example `curl -fsSL https://keepmum.app/install.sh | sh -s -- --rules-only`:

| Option | What it does |
| --- | --- |
| `--rules-only` | no model: [the rules alone](/docs/masking/rules-only/), for a small server |
| `--no-service` | do not set up the service |
| `--no-protect` | leave the agents' settings alone; `keepmum protect on` changes them later |
| `--version 0.1.0a22` | that release, not the newest |
| `--archive <file>` | a `keepmum-*-linux-*.tar.gz` you downloaded, its `.sha256` file beside it |
| `--uninstall` | take it all out |

- **Upgrade:** run the command again. It replaces the program and restarts the service, and leaves the model, the service and protection as you set them. keepmum on Linux does not look for updates itself.
- **Uninstall:** `--uninstall` turns protection off, then removes the service and the program. The models (`~/.local/share/keepmum`) and your settings and logs (`~/.config/keepmum`) stay, for you to delete.
- **On a server,** run `loginctl enable-linger` once, so keepmum keeps running while you are logged out.
- **Without systemd** (a container, some WSL setups), it installs the program and the model only. Run `keepmum serve`, then `keepmum protect on` in another terminal.
- **Installed with uv before?** Run `uv tool uninstall keepmum` first; the installer stops if it finds another keepmum.

The model runs on the CPU, about 1.5 GB in memory while loaded, most of it the file's pages. In Docker on an M5 Pro, 16,000 characters took 0.8 seconds with 16 cores and 3.7 with 2; keepmum scans a text once and remembers it.

The optional [injection and harm checks](/docs/checks/) run on the CPU too. Their models are a download each:

```sh
keepmum guard setup injection                 # and `keepmum guard setup harm`
keepmum guard injection warn
```

With 2 cores in Docker on an M5 Pro, each check took about 0.03 seconds on a short tool result, and under a second the first time, while its model loads. For [local mode](/docs/checks/local/), use Ollama: Splash runs only on a Mac. The Mac app is not available on Linux.

### From source on Linux

With Python 3.12+, uv, git and a C++ compiler:

```sh
sudo apt install git g++                      # Debian, Ubuntu
git clone https://github.com/blueandhack/keepmum.git && cd keepmum
uv tool install --editable .
native/pf-serve/build.sh                      # pf-serve for this machine's CPU
native/llama-server/build.sh                  # for the injection and harm checks; takes a few minutes
keepmum setup                                 # downloads the model (1.6 GB, once)
keepmum doctor
keepmum selftest
```

For a build to copy to another machine, set `PF_NATIVE=OFF` and `LLAMA_NATIVE=OFF`. [Run it in the background](/docs/start/background/#keep-it-running) has the systemd service.

## Windows

keepmum does not run on Windows itself. With Docker, its self-test and [Drawerrr's benchmark](https://github.com/blueandhack/keepmum/blob/main/bench/README.md#drawerrrs-data-leakage-challenge) run in a Linux container; from keepmum's folder, in PowerShell or a shell:

```sh
docker run --rm -v "$PWD:/src:ro" python:3.12-slim sh -c "cp -r /src /keepmum && pip install -q /keepmum && keepmum model off && keepmum selftest"
```

WSL 2 is a Linux system, so the Linux steps above should work in it, but keepmum has not been tested there.

Next: [use keepmum with your agents](/docs/start/agents/), or [run it in the background for every session](/docs/start/background/).
