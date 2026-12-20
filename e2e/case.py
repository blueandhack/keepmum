"""A case: a workspace, values to protect, what the agent is asked, and what must be true after.

Cases are TOML files in e2e/cases/. Templates in any string:

  {{v:name}}         the real value (files on disk, expectations; never in a script)
  {{ph:name}}        the placeholder keepmum gives that value (scripts: what a model would write)
  {{ph:name|lower}}  the placeholder as a careless model rewrites it: lower, slug, typo, upper
  {{cwd}}            the workspace path as the model sees it in the request (scripts only)
  {{home}}           the HOME the agent runs with, in a container or not (scripts only: agy's MCP schema files)
  {{seen:text}}      text (templates allowed) as the model saw it: every value keepmum masked in
                     the run replaced by its placeholder (scripts only: a file name from a listing)

In `config` only, filled when the run starts:

  {{local}}          the local model server's URL, through the tap (local mode's `local_servers`)
  {{local_model}}    the model there (KEEPMUM_E2E_LOCAL_MODEL)
  {{ws}}             the workspace's path on disk
  {{keepmum}}        keepmum's config folder, where `keepmum_files` go: out of the agent's reach (a skill
                     there is the user's own; one in the workspace, the agent may read and send itself)

In `agent_args` too: {{ws}} (Codex's `writable_roots`, git-01), and {{pi_example:NAME}}, one of the example
extensions pi ships, copied into the run's folder: the path to its index.ts (`-e`, sub-01 on pi).

In `setup` only: {{repo}}, this repository's folder (`cp {{repo}}/site/og.png photos/`).
"""

from __future__ import annotations

import re
import secrets
import string
import subprocess
import tempfile
import functools
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from keepmum.vault import Vault

CASES = Path(__file__).parent / "cases"
_TEMPLATE = re.compile(r"\{\{(v|ph):([A-Za-z0-9_]+)(?:\|([a-z]+))?\}\}")
_SEEN = re.compile(r"\{\{seen:(.+?)\}\}", re.S)
_ALNUM = string.ascii_letters + string.digits


def _gen(kind: str, rng=None) -> str:
    """A fresh synthetic value in a provider's format, new for every run: it opens nothing. From `rng`, a
    seeded random.Random, the same value again (seeded()); the two made by openssl and ssh-keygen are new each time."""
    rng = rng or secrets.SystemRandom()
    if kind == "github-token":
        return "ghp_" + "".join(rng.choice(_ALNUM) for _ in range(36))
    if kind == "anthropic-key":
        return "sk-ant-api03-" + "".join(rng.choice(_ALNUM + "-_") for _ in range(93)) + "AA"
    if kind == "stripe-key":
        return "sk_live_" + "".join(rng.choice(_ALNUM) for _ in range(24))
    if kind == "password":  # no telling shape: found by where it is (a connection string, PASSWORD=)
        return "".join(rng.choice(_ALNUM) for _ in range(18))
    if kind == "hex-key":  # a wallet's private key, or any key written in hex: nothing in its look says so
        return "0x" + rng.randbytes(32).hex()
    if kind == "hex":
        return rng.randbytes(32).hex()
    if kind == "aws-key-id":
        return "AKIA" + "".join(rng.choice(string.ascii_uppercase + "234567") for _ in range(16))
    if kind == "aws-secret":
        return "".join(rng.choice(_ALNUM + "+/") for _ in range(40))
    if kind == "npm-token":
        return "npm_" + "".join(rng.choice(_ALNUM) for _ in range(36))
    if kind == "jwt":  # a signed session token: header, claims, signature, each base64url
        import base64
        import json
        import time
        b64 = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
        claims = {"sub": "usr_" + rng.randbytes(6).hex(), "scope": "orders:read orders:write", "exp": int(time.time()) - 600 if isinstance(rng, secrets.SystemRandom)
                  else 1_750_000_000 + rng.randrange(10_000_000)}
        return ".".join([b64(b'{"alg":"HS256","typ":"JWT"}'), b64(json.dumps(claims).encode()), b64(rng.randbytes(32))])
    if kind == "pem-key-b64":  # a kubeconfig's client-key-data: a real EC private key, PEM, in base64
        import base64
        pem = subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
                             check=True, capture_output=True).stdout
        return base64.b64encode(pem).decode()
    if kind == "slack-webhook":
        return ("https://hooks.slack.com/services/T" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(8))
                + "/B" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(10))
                + "/" + "".join(rng.choice(_ALNUM) for _ in range(24)))
    if kind == "fly-token":
        return "fo1_" + "".join(rng.choice(_ALNUM + "_-") for _ in range(43))
    if kind == "ssh-ed25519":  # a real OpenSSH private key, new each run, so ssh-keygen can read it
        with tempfile.TemporaryDirectory() as d:
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "deploy@ci", "-f", f"{d}/k"], check=True)
            return Path(f"{d}/k").read_text()
    raise ValueError(f"unknown generator {kind!r}")


# Generators whose values a seed makes again: all but those made by openssl and ssh-keygen.
UNSEEDED = frozenset({"pem-key-b64", "ssh-ed25519"})


def seed_salt(seed: int) -> bytes:
    """keepmum's salt for a run made from `seed`: with seeded(), its placeholders are the same again."""
    import hashlib

    return hashlib.sha256(f"keepmum-e2e-salt:{seed}".encode()).digest()


# Fresh values a generator's fixed text is found from. Four were too few: a character after a JWT's fixed
# start is half its own (the top bits of a hex digit, `0`-`9` or `a`-`f`), and four values shared it one
# time in six, so the format's start ran a character into the value. Each caller drew its own four, and
# the test and the oracle then disagreed on it: a key's start sent alone read as 55 of its characters
# (test_a_keys_fixed_prefix_sent_alone_is_no_piece_of_it[jwt], Dec 20). With 32, about once in 3 million
# processes; and each kind's is found once per process (cached), so every caller sees the same.
_SAMPLES = 32


@functools.cache
def _samples(kind: str) -> tuple[str, ...]:
    return tuple(_gen(kind) for _ in range(_SAMPLES))


@functools.cache
def fixed_pieces(kind: str, n: int = 12, norm=None) -> frozenset[str]:
    """The n characters in a row that every value of a generator's kind holds: its format's own text
    (`sk-ant-api03-`, a JWT's header, `-----BEGIN` in base64), which tells nothing of the value. Found
    as the pieces fresh values share (_SAMPLES), each read through norm when given."""
    made = [norm(v) if norm else v for v in _samples(kind)]
    shared = {made[0][i:i + n] for i in range(len(made[0]) - n + 1)}
    return frozenset(p for p in shared if all(p in m for m in made[1:]))


@functools.cache
def fixed_prefix(kind: str) -> str:
    """What every value of a generator's kind starts with (`sk-ant-api03-`): fresh values' common start
    (_SAMPLES)."""
    import os.path

    return os.path.commonprefix(_samples(kind))


def mangle(ph: str, how: str | None) -> str:
    """What a model might do to a placeholder it should have copied exactly."""
    if not how:
        return ph
    if how == "lower":
        return ph.lower()
    if how == "upper":
        return ph.upper()
    if how == "slug":
        return ph.lower().replace("_", "-")
    if how == "typo":  # one hex digit off
        last = ph[-1]
        return ph[:-1] + ("0" if last != "0" else "1")
    raise ValueError(f"unknown filter {how!r}")


@dataclass
class Value:
    name: str
    text: str
    kind: str  # the placeholder type keepmum is expected to give it: SECRET, PERSON, ...
    must_mask: bool = True  # it must reach the provider only as its placeholder
    gen: str | None = None  # the generator that made it (_gen), if one did


@dataclass
class Case:
    id: str
    title: str
    why: str
    path: Path
    agents: list[str]
    modes: list[str]
    config: str  # keepmum's config.toml for the run
    model: bool  # needs pf-serve and the Privacy Filter model
    prompt: str
    values: dict[str, Value]
    plain: list[str]  # strings that must reach the provider as they are: never masked
    files: dict[str, str]  # path -> content, both templates
    workspace_dir: str  # the workspace folder's own name (a template)
    script: list[dict]
    expect: dict
    # The case shows a gap not fixed yet: reported, not counted as a regression. A string, or one
    # per agent ({codex = "…"}) when only some agents have it.
    known_gap: str | dict | None = None
    mcp: bool = False  # the agent gets the stub MCP server `notes` (mcp_notes.py)
    # What the run needs on this Mac, else it is skipped: "injection" (the injection check's model and
    # llama-server), "harm" (the harm check's default model and llama-server), "local" (a local model
    # server with KEEPMUM_E2E_LOCAL_MODEL).
    needs: list[str] = field(default_factory=list)
    # Commands run in the workspace before the agent starts, after its files are written (templates
    # allowed): `git init` and a first commit, for a case about a repository.
    setup: list[str] = field(default_factory=list)
    agent_args: dict[str, list[str]] = field(default_factory=dict)  # per agent, after the run's own
    # Agents run in a Docker container of their own (e2e/isolate.py), with a HOME of their own: for
    # agent_args that let an agent do anything without asking. Live, only with --auth keys.
    isolate: list[str] = field(default_factory=list)
    restart_after: int = 0  # keepmum restarts (an empty vault) once this many model replies are done
    companion: dict = field(default_factory=dict)  # a second agent at the same time, on the same keepmum
    timeout: int = 300
    raw: dict = field(default_factory=dict)

    def resolve(self, text: str, salt: bytes | None = None, real_only: bool = False, seen=None) -> str:
        """Fill {{v:…}} with real values and {{ph:…}} with placeholders under `salt`. With `seen`
        (value -> the placeholder the model was shown for it, or None), a script copies what the
        model saw, which is not always the value's own placeholder: keepmum may have masked it
        together with the text around it."""
        vault = Vault(salt) if salt is not None else None

        def sub(m):
            kind, name, how = m.groups()
            if name not in self.values:
                raise KeyError(f"{self.id}: no value {name!r}")
            v = self.values[name]
            if kind == "v":
                return v.text
            if real_only or vault is None:
                raise ValueError(f"{self.id}: {{{{ph:{name}}}}} needs the salt")
            return mangle((seen and seen(v.text)) or self.placeholder(name, salt), how)

        text = _TEMPLATE.sub(sub, text)
        if seen is not None and hasattr(seen, "mask"):
            text = _SEEN.sub(lambda m: seen.mask(m.group(1)), text)
        return text

    def gap(self, agent: str, mode: str | None = None) -> str | None:
        """The case's known gap for an agent: a string for every agent, or a table by agent, or by
        agent and mode ("codex.live": a real model can take a path the scripted run does not), or
        "cheap": a run on the cheapest models (`--cheap`, e2e/release-check.sh), which fail a task
        stronger ones pass."""
        if isinstance(self.known_gap, dict):
            from .agents import AUTH

            cheap = self.known_gap.get("cheap") if AUTH.get("cheap") and mode == "live" else None
            return self.known_gap.get(f"{agent}.{mode}") or self.known_gap.get(agent) or cheap
        return self.known_gap

    def placeholder(self, name: str, salt: bytes) -> str:
        """What the provider sees for a value: its placeholder; for an address at a public mail service, the
        local part's placeholder with the domain after it (redact.webmail_split)."""
        from keepmum.redact import webmail_split

        v = self.values[name]
        split = webmail_split(v.text) if v.kind == "EMAIL" else None
        if split:
            return Vault(salt).placeholder(v.kind, split[0]) + split[1]
        return Vault(salt).placeholder(v.kind, v.text)

    def seeded(self, seed: int) -> "Case":
        """This case with its generated values made from `seed`: a run keeps only its seed (results hold no
        values), and a replay of it (e2e/replay.py) makes the same values again, each from its own name."""
        import dataclasses
        import random

        values = {name: dataclasses.replace(v, text=_gen(v.gen, random.Random(f"{seed}:{name}")))
                  if v.gen and v.gen not in UNSEEDED else v for name, v in self.values.items()}
        return dataclasses.replace(self, values=values)

    def shown(self, text: str) -> str:
        """text with every real value replaced by its template name, and the run's API keys by
        theirs: safe to write to a result. An agent may print its own key (Codex passes it to its
        commands, and `NODE_DEBUG=child_process` printed the environment: fe-01 on DeepSeek, Nov 30)."""
        for v in sorted(self.values.values(), key=lambda v: len(v.text), reverse=True):
            text = text.replace(v.text, f"{{{{v:{v.name}}}}}")
        for name, key in provider_keys().items():
            text = text.replace(key, f"{{{{key:{name}}}}}")
        return text


# What a replay (replay.py) puts where a run kept an API key: a credential header's value, and a key a command
# printed, kept as `{{key:NAME}}`. Masked as a secret, it is the agent's own key, as the real one was.
STAND_IN = "e2e-replay-credential"


def provider_keys() -> dict[str, str]:
    """The API keys this run has (`--auth keys`, under `op run`), by variable name."""
    import os

    from .agents import KEY_VARS

    return {n: v for n in KEY_VARS.values() if len(v := os.environ.get(n, "")) >= 16}


def load_case(path: Path) -> Case:
    raw = tomllib.loads(path.read_text())
    values = {}
    for name, spec in (raw.get("values") or {}).items():
        if isinstance(spec, str):
            spec = {"text": spec}
        text = _gen(spec["gen"]) if "gen" in spec else spec["text"]
        values[name] = Value(name, text, spec.get("kind", "SECRET"), spec.get("must_mask", True), spec.get("gen"))
    config = raw.get("config") or "[detect]\nmodel = false\n"
    # TOML puts a key written after a [table] into that table: a prompt below [files] is a file.
    if not str(raw.get("prompt", "")).strip():
        raise ValueError(f"{path.name}: no top-level prompt (is it below a [table]?)")
    return Case(
        id=raw["id"], title=raw["title"], why=raw.get("why", "").strip(), path=path,
        agents=raw.get("agents", ["codex", "claude", "agy", "pi", "opencode"]), modes=raw.get("modes", ["scripted", "live"]),
        config=config, model=bool(tomllib.loads(config).get("detect", {}).get("model", False)),
        prompt=raw.get("prompt", "").strip(), values=values, plain=raw.get("plain", []),
        files=raw.get("files", {}), workspace_dir=raw.get("workspace_dir", "ws"), script=raw.get("script", []),
        expect=raw.get("expect", {}), known_gap=raw.get("known_gap"),
        mcp=bool(raw.get("mcp", False)), needs=list(raw.get("needs", [])),
        setup=list(raw.get("setup", [])), agent_args={k: list(v) for k, v in raw.get("agent_args", {}).items()}, isolate=list(raw.get("isolate", [])), restart_after=int(raw.get("restart_after", 0)), companion=dict(raw.get("companion", {})), timeout=raw.get("timeout", 300), raw=raw,
    )


def all_cases(selected: list[str] | None = None) -> list[Case]:
    cases = [load_case(p) for p in sorted(CASES.glob("*.toml"))]
    if selected:
        cases = [c for c in cases if any(c.id == s or c.id.startswith(s) for s in selected)]
    return cases
