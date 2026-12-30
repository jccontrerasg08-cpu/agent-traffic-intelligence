"""Contract checks for committed research notebooks."""

from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any


def _source(cell: dict[str, Any]) -> str:
    source = cell["source"]
    return "".join(source) if isinstance(source, list) else source


def test_pf2_research_notebook_is_valid_and_unexecuted() -> None:
    path = Path(__file__).parents[2] / "notebooks" / "01_ati_pf2_ml_research.ipynb"
    notebook = json.loads(path.read_text(encoding="utf-8"))

    assert notebook["nbformat"] == 4
    assert notebook["nbformat_minor"] >= 4
    assert notebook["metadata"]["kernelspec"]["name"] == "python3"
    assert notebook["cells"]

    code_cells = 0
    for index, cell in enumerate(notebook["cells"]):
        assert cell["cell_type"] in {"markdown", "code"}
        source = _source(cell)
        assert source.strip(), f"Notebook cell {index} is empty"
        if cell["cell_type"] == "code":
            code_cells += 1
            assert cell["execution_count"] is None
            assert cell["outputs"] == []
            ast.parse(source, filename=f"{path}:cell-{index}")

    assert code_cells >= 2
    all_text = "\n".join(_source(cell) for cell in notebook["cells"])
    assert "ati pf2-transfer" in all_text
    assert "synthetic" in all_text.lower()
    assert "identity verification" in all_text.lower()
