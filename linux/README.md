# keepmum for Linux

`install.sh` installs a ready-built keepmum for one user, without root: the program, the model, a systemd user service, and protection for the coding agents that are there. Run again, it upgrades the program and leaves the model, the service and protection as they were set. `--uninstall` undoes it. Its first lines list the options and every file it writes.

| File | What it does |
| --- | --- |
| `build.sh [arm64\|x86_64]` | builds `dist/keepmum-<version>-linux-<arch>.tar.gz` and its `.sha256`, in Docker |
| `bundle.sh` | what `build.sh` runs in the container: Python, keepmum, pf-serve and llama-server in one folder |
| `install.sh` | what a user runs |
| `test-install.sh <archive>` | install, upgrade, a bad download and uninstall, with a real systemd; for a throwaway machine only |

The download is about 40 MB (116 MB installed), and needs glibc 2.28 or later (Debian 10, Ubuntu 20.04, Fedora 29, RHEL 8) and, on x86, AVX2. Alpine has no glibc, and is refused.

Build each processor's download on that processor: under emulation on an Apple silicon Mac the x86 compiler crashes. `.github/workflows/linux-app.yml` builds and tests both, and keeps them with its run for a week.

## Releasing

From the workflow's run on the release's commit, add the four files to the GitHub release next to the DMG:

```sh
gh run download <run id> --dir dist/linux
gh release upload v<version> dist/linux/*/keepmum-*
```

`install.sh` takes the newest release that has a download for the machine's processor, alphas included.
