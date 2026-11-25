"""The Torq candidate list (docs/competitor-ideas.md, 2026-11-25).

Jessica read the Torq home page in Chrome on 2026-11-25 and paraphrased the
"Torq AI SOC Platform" section (seven tabs: Triage, Manage, Investigate,
Respond, Threat Hunt, Report, Context). This pins the six Q candidates (Q1-Q6,
Joe's ranking) into the repo's candidate list: each names the Torq tab it came
from and the page URL, the files it would touch, why it fits a read-only agent,
and the data it needs. The list stays candidates, not commitments. Offline:
reads tracked files only.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
IDEAS = PROJECT_ROOT / "docs" / "competitor-ideas.md"

TORQ_URL = "https://torq.io/"
TORQ_DATE = "2026-11-25"
TORQ_MARKER = f"## Torq candidates ({TORQ_DATE})"

HEADING = re.compile(r"^##\s+(Q\d+)\s+—", flags=re.MULTILINE)

# Joe's ranking: each Q and the Torq tab(s) it came from.
TAB_BY_Q = {
    "Q1": ("Triage", "Context"),
    "Q2": ("Threat Hunt",),
    "Q3": ("Triage",),
    "Q4": ("Manage",),
    "Q5": ("Respond",),
    "Q6": ("Report",),
}


def _text() -> str:
    assert IDEAS.is_file(), "docs/competitor-ideas.md is missing"
    return IDEAS.read_text(encoding="utf-8")


def _torq_section() -> str:
    text = _text()
    assert TORQ_MARKER in text, "no Torq section in docs/competitor-ideas.md"
    return text[text.index(TORQ_MARKER):]


def _candidates() -> dict[str, str]:
    """Map each Q-number to its text block, up to the next Q heading."""
    section = _torq_section()
    matches = list(HEADING.finditer(section))
    assert matches, "no '## Q<n> —' candidate headings in the Torq section"
    blocks: dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(section)
        blocks[match.group(1)] = section[match.start():end]
    return blocks


def test_the_torq_list_names_its_provenance():
    text = _text()
    assert TORQ_DATE in text
    assert TORQ_URL in text
    assert "Torq AI SOC Platform" in text
    # The header now names both sources: Vanta and Torq.
    assert "Vanta and Torq" in text


def test_there_are_six_torq_candidates_in_order():
    assert list(_candidates()) == [f"Q{n}" for n in range(1, 7)]


def test_every_torq_candidate_cites_its_tab_and_url():
    missing = []
    for name, block in _candidates().items():
        if TORQ_URL not in block:
            missing.append(f"{name}: no Torq URL")
        for tab in TAB_BY_Q[name]:
            if tab not in block:
                missing.append(f"{name}: no {tab!r} tab")
    assert not missing, missing


def test_every_torq_candidate_names_its_files_why_and_data():
    missing = []
    for name, block in _candidates().items():
        if "Files it would touch" not in block:
            missing.append(f"{name}: files")
        if "Why it fits" not in block:
            missing.append(f"{name}: why")
        if "Data it needs" not in block:
            missing.append(f"{name}: data")
    assert not missing, missing


def test_the_torq_list_stays_candidates_not_commitments():
    text = _text()
    assert "Candidates, not commitments" in text
    lowered = text.lower()
    assert "read-only" in lowered
    assert "synthetic data" in lowered


def test_q5_keeps_the_agent_from_executing_anything():
    block = _candidates()["Q5"]
    assert "executes nothing" in block
    assert "PROJECT_BRIEF" in block and "C2" in block


def test_own_records_vs_graph_data_lines():
    blocks = _candidates()
    for name in ("Q1", "Q3", "Q4", "Q6"):
        assert "ITDR's own records (no Graph needed)" in blocks[name], name
    # Q2's hunt run needs tenant-wide Graph reads and is marked as on hold.
    q2 = blocks["Q2"]
    assert "signIns" in q2 and "directoryAudits" in q2
    assert "AuditLog.Read.All" in q2
    assert "live tenant on hold" in q2
    # Q5 reads no Graph data.
    assert "no graph read" in blocks["Q5"].lower()
