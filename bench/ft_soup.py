"""Average the weights of fine-tunes from the same base (a "model soup"): often steadier than any one of them.

    uv run --group torch python bench/ft_soup.py OUT MODEL_DIR MODEL_DIR [...]

Each MODEL_DIR is an ft_train.py output (model.safetensors and the tokenizer files); OUT gets their mean weights
and the first one's other files.
"""

from __future__ import annotations

import shutil
import sys
from pathlib import Path


def main() -> None:
    from safetensors.torch import load_file, save_file

    out, dirs = Path(sys.argv[1]), [Path(d) for d in sys.argv[2:]]
    if len(dirs) < 2:
        sys.exit(__doc__)
    states = [load_file(d / "model.safetensors") for d in dirs]
    keys = states[0].keys()
    assert all(s.keys() == keys for s in states), "the models differ in their tensors"
    mean = {k: (sum(s[k].float() for s in states) / len(states)).to(states[0][k].dtype) for k in keys}
    out.mkdir(parents=True, exist_ok=True)
    for f in dirs[0].iterdir():
        if f.name != "model.safetensors" and f.is_file():
            shutil.copyfile(f, out / f.name)
    save_file(mean, out / "model.safetensors", metadata={"format": "pt"})
    print(f"{out}: mean of {', '.join(d.name for d in dirs)}")


if __name__ == "__main__":
    main()
