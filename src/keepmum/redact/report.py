"""What the Logs page shows of a masked value: its type, its first and last character, the text around it."""

from __future__ import annotations

from ..detect import Span
from ..vault import PLACEHOLDER

# Below this length the first and last characters give too much of a value away: show none.
PREVIEW_MIN = 8


def preview(value: str) -> str:
    """The first and last character of a masked value, for the Logs page: `g…w`. Shorter
    values show nothing but dots."""
    return f"{value[0]}…{value[-1]}" if len(value) >= PREVIEW_MIN else "•••"


# Characters of text kept on each side of a masked value for the Logs page's context.
CONTEXT = 80


# Characters of a flagged text kept for the Logs page's check details.
CHECK_TEXT = 4000


def _marks(text: str, spans: list[Span]) -> list[tuple[int, int, str]]:
    return sorted([(s.start, s.end, s.type) for s in spans]
                  + [(m.start(), m.end(), m.group(1)) for m in PLACEHOLDER.finditer(text)])


def _render(text: str, marks, a: int, b: int) -> str:
    """text[a:b] with each masked value and placeholder in it shown whole as its type."""
    out, pos = [], a
    for s, e, kind in marks:
        if e <= a or s >= b or e <= pos:
            continue
        if s > pos:
            out.append(text[pos:s])
        out.append(f"‹{kind}›")
        pos = e
    if pos < b:
        out.append(text[pos:b])
    return "".join(out)


def context(text: str, spans: list[Span], start: int, end: int) -> tuple[str, str]:
    """The text before and after text[start:end], CONTEXT characters each way, as the provider
    saw it but with every masked value in it, and every placeholder, shown as its type: `‹SECRET›`.
    A value or placeholder cut by the window is shown whole as its type, never in part."""
    marks = _marks(text, spans)
    a, b = max(0, start - CONTEXT), min(len(text), end + CONTEXT)
    return ("…" if a > 0 else "") + _render(text, marks, a, start), _render(text, marks, end, b) + ("…" if b < len(text) else "")


def as_types(text: str, spans: list[Span] = (), limit: int = CHECK_TEXT) -> str:
    """A whole text for the Logs page, every masked value and placeholder in it shown as its type
    (`‹SECRET›`), never in part; at most `limit` characters of it, and how many more there were."""
    end = len(text) if len(text) <= limit else limit
    shown = _render(text, _marks(text, list(spans)), 0, end)
    return shown if end == len(text) else shown + f"\n… {len(text) - end:,} more characters"


def finders(sources) -> list[str]:
    """Every detector that found a value, for the Logs page, yours first, then built-in rules, then
    the model: `yours:<name>`, `rule:<id>`, `model`."""
    out = []
    for x in sorted(set(sources)):
        if x.startswith("rules:"):
            out.append("rule:" + x[len("rules:"):])
        elif x.startswith("user:"):
            out.append("yours:" + x[len("user:"):])
        elif x and x != "known" and "model" not in out:
            out.append("model")
    return sorted(out, key=lambda x: ("yours:", "rule:", "model").index(x.split(":")[0] + (":" if ":" in x else "")))


def detector_of(source: str) -> tuple[str, str]:
    """(detector, rule) for a span's source, preferring your rule, then a built-in rule, then the
    model: rules:github-token|pf-serve -> ("rules", "github-token")."""
    parts = source.split("|")
    for prefix, name in (("user:", "user"), ("rules:", "rules")):
        hit = next((x for x in parts if x.startswith(prefix)), None)
        if hit:
            return name, hit[len(prefix):]
    if "known" in parts and len(parts) == 1:
        return "known", ""
    return "model", ""
