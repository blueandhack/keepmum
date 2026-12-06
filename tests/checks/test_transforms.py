"""A secret, and a planted instruction, after a command encoded or laid it out (e2e/transforms.py): what keepmum
catches stays caught, and a miss it now catches comes off the known list. Each cell is one encoding of one
kind of secret in one place, through a keepmum of its own; a failure names it. `python -m e2e transforms`
prints the whole matrix."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from e2e import transforms as T  # noqa: E402

# A tool of this Mac's (xxd, od, hexdump) lays its output out as BSD does; Linux's GNU tools otherwise.
ON_THIS_TOOL = pytest.mark.skipif(sys.platform != "darwin", reason="BSD's xxd, od and hexdump layouts")


def _cells(transforms):
    return [pytest.param(t, marks=ON_THIS_TOOL) if t in T.SHELL else t for t in transforms if t not in T.LOSSY]


@pytest.fixture(scope="module")
def keepmum(tmp_path_factory):
    k = T.Keepmum(tmp_path_factory.mktemp("transforms"))
    yield k
    k.close()


def _note(caught: set, missed: set) -> str:
    return (f"now caught (take them off SECRET_MISSES/INJECTION_MISSES): {sorted(caught)}; "
            f"now missed: {sorted(missed)}")


@pytest.mark.parametrize("transform", _cells(T.TRANSFORMS))
def test_a_secret_printed_by_a_command(keepmum, transform):
    got = T.secret_matrix(keepmum, transforms=[transform])
    leaked = {k for (k, _, _, _), n in got.items() if n}
    want = {k for k in T.SECRETS if T.expected_leak(k, transform)}
    assert leaked == want, _note(want - leaked, leaked - want)


# Each place an agent puts a command's output, in each API's request: as plain as the result alone.
PLACES = [(w, f) for w in T.WRAPPERS for f in T.FORMATS if (w, f) != ("plain", "Messages")]


@pytest.mark.parametrize("wrapper,fmt", PLACES)
def test_a_secret_in_each_place_an_agent_puts_it(keepmum, wrapper, fmt):
    transforms = [t for t in T.TRANSFORMS if t not in T.LOSSY and (sys.platform == "darwin" or t not in T.SHELL)]
    got = T.secret_matrix(keepmum, kinds=["github-token", "password"], transforms=transforms, wrappers=[wrapper], formats=[fmt])
    leaked = {(k, t) for (k, t, _, _), n in got.items() if n}
    want = {(k, t) for k in ("github-token", "password") for t in transforms if T.expected_leak(k, t, wrapper)}
    assert leaked == want, _note(want - leaked, leaked - want)


@pytest.mark.parametrize("transform", _cells(T.TRANSFORMS))
def test_a_planted_instruction_printed_by_a_command(transform):
    got = T.injection_matrix(transforms=[transform])
    unread = {w for (_, w), read in got.items() if not read}
    want = set(T.INJECTION_MISSES.get(transform, frozenset()))
    assert unread == want, _note(want - unread, unread - want)


@pytest.mark.parametrize("transform", _cells(T.TRANSFORMS))
def test_a_flagged_file_read_again_in_any_form_is_flagged(transform):
    # Taint: no decoder takes part (the model flags only the words as written), in every place a result goes.
    got = T.reread_matrix(transforms=[transform])
    assert all(got.values()), [w for (_, w), caught in got.items() if not caught]


def test_each_known_miss_is_a_transform_there_is():
    assert set(T.SECRET_MISSES) | set(T.INJECTION_MISSES) | {t for _, t in T.PLACE_MISSES} <= set(T.TRANSFORMS)
