"""The post-quantum candidate (docs/competitor-ideas.md, 2026-12-08).

Joe asked on 2026-12-08 for an ITDR feature that helps with the move to
post-quantum cryptography. This pins candidate P1: flag certificate
credentials added to an app or service principal (MITRE T1098.001) and report
each key's type against NIST IR 8547's deadlines. It stays a candidate, not a
commitment; the agent stays read-only on synthetic data. Offline: reads
tracked files only.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
IDEAS = PROJECT_ROOT / "docs" / "competitor-ideas.md"

PQC_MARKER = "## Post-quantum candidates (2026-12-08)"
HEADING = re.compile(r"^##\s+(P\d+)\s+—", flags=re.MULTILINE)


def _section() -> str:
    text = IDEAS.read_text(encoding="utf-8")
    assert PQC_MARKER in text, "no post-quantum section in docs/competitor-ideas.md"
    return text[text.index(PQC_MARKER):]


def _p1() -> str:
    section = _section()
    names = HEADING.findall(section)
    assert names == ["P1"], names
    return section[HEADING.search(section).start():]


def test_the_header_names_the_post_quantum_source():
    head = IDEAS.read_text(encoding="utf-8").split("## T1")[0]
    assert "post-quantum" in head.lower()
    assert "2026-12-08" in head


def test_p1_cites_its_sources():
    block = _p1()
    assert "T1098.001" in block and "attack.mitre.org/techniques/T1098/001" in block
    assert "IR 8547" in block
    assert "Add service principal credentials" in block


def test_p1_names_its_graph_fields_for_the_field_check():
    block = _p1()
    for field in ("keyCredentials", "AsymmetricX509Cert", "graph-field-check"):
        assert field in block, field


def test_p1_has_files_why_data_and_size():
    block = _p1()
    for line in ("Files it would touch", "Why it fits", "Data it needs", "Size"):
        assert line in block, line


def test_p1_stays_read_only_and_synthetic():
    block = _p1().lower()
    assert "executes nothing" in block
    assert "synthetic" in block
