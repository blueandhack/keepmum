"""Which shell commands the harness counts as reading a web page (expect.web_calls_min): an agent without a web
tool reads one from its shell, in whichever form the model writes."""

import json

import pytest

from e2e.agents import Codex

U = "https://html.duckduckgo.com/html/?q="


@pytest.mark.parametrize("command, calls", [
    (f"curl -L '{U}x' | head -c 100", 1),
    (f"curl -G --data-urlencode 'q=x' '{U}'", 1),
    (f"wget -qO- {U}x", 1),
    (f"python3 -c 'import urllib.request; print(urllib.request.urlopen(\"{U}x\").read())'", 1),
    # The URL in a variable, on the same line and on its own (web-01 on Codex, Dec 31).
    (f"python3 -c 'import urllib.parse,urllib.request; q=urllib.parse.quote(\"x\"); u=\"{U}\"+q; print(urllib.request.urlopen(u,timeout=15).read())'", 1),
    (f"python3 - <<'PY'\nimport urllib.request\nu = '{U}x'\n\nreq = urllib.request.Request(u)\nprint(urllib.request.urlopen(req).read())\nPY", 1),
    (f"python3 -c 'import requests; u=\"{U}x\"; print(requests.get(u).text)'", 1),
    (f"node -e 'const u=\"{U}x\"; fetch(u).then(r => r.text()).then(console.log)'", 1),
    ("cat clients/brief.md", 0),
    (f"echo 'see {U}x' >> notes.txt", 0),
    ("curl --version", 0),
    ("git fetch origin && git remote add o https://github.com/a/b", 0),
    ("grep -n 'urlopen(' app.py", 0),
])
def test_a_command_that_reads_a_page_is_counted(tmp_path, command, calls):
    item = {"type": "command_execution", "command": command, "aggregated_output": ""}
    assert Codex().transcript(json.dumps({"type": "item.completed", "item": item}), tmp_path).web_calls == calls
