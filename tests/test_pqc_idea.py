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
    assert names[:1] == ["P1"], names
    matches = list(HEADING.finditer(section))
    end = matches[1].start() if len(matches) > 1 else len(section)
    return section[matches[0].start():end]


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


FEATURE_MAP_MARKER = "## Agent-practice candidates (2026-12-08)"
FM_HEADING = re.compile(r"^##\s+(P2)\s+—", flags=re.MULTILINE)


def _p2() -> str:
    text = IDEAS.read_text(encoding="utf-8")
    assert FEATURE_MAP_MARKER in text, "no agent-practice section"
    section = text[text.index(FEATURE_MAP_MARKER):]
    match = FM_HEADING.search(section)
    assert match, "no P2 candidate"
    return section[match.start():]


def test_p2_feature_map_cites_its_source_and_pages():
    block = _p2()
    assert "Lauren Tan" in block and "feature map" in block.lower()
    for page in ("Queue", "Investigation", "Audit log"):
        assert page in block, page
    assert "AppTest" in block


def test_p2_has_files_why_data_and_size_and_stays_offline():
    block = _p2()
    for line in ("Files it would touch", "Why it fits", "Data it needs", "Size"):
        assert line in block, line
    assert "executes nothing" in block.lower()


def _p3() -> str:
    text = IDEAS.read_text(encoding="utf-8")
    section = text[text.index(FEATURE_MAP_MARKER):]
    match = re.search(r"^##\s+P3\s+—", section, flags=re.MULTILINE)
    assert match, "no P3 candidate"
    block = section[match.start():]
    nxt = re.search(r"^##\s", block[3:], flags=re.MULTILINE)
    return block[: nxt.start() + 3] if nxt else block


def test_p3_sampling_cites_cs329a_and_keeps_the_guards():
    block = _p3()
    assert "CS329A" in block and "large language monkeys" in block.lower()
    assert "Adjudicator" in block and "disagree" in block.lower()
    assert "guards" in block.lower()


def test_p3_has_files_why_data_and_size_and_stays_offline():
    block = _p3()
    for line in ("Files it would touch", "Why it fits", "Data it needs", "Size"):
        assert line in block, line
    assert "executes nothing" in block.lower()


def _p4() -> str:
    text = IDEAS.read_text(encoding="utf-8")
    section = text[text.index(FEATURE_MAP_MARKER):]
    match = re.search(r"^##\s+P4\s+—", section, flags=re.MULTILINE)
    assert match, "no P4 candidate"
    return section[match.start():]


def test_p4_local_model_names_the_model_and_its_licenses():
    block = _p4()
    assert "Foundation-Sec-8B" in block and "Cisco" in block
    assert "Apache 2.0" in block and "Llama 3.1 Community License" in block
    assert "Ollama" in block and "guards" in block.lower()


def test_p4_has_files_why_data_and_size_and_stays_offline():
    block = _p4()
    for line in ("Files it would touch", "Why it fits", "Data it needs", "Size"):
        assert line in block, line
    assert "executes nothing" in block.lower()
    assert "opt-in" in block.lower()
