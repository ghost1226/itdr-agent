"""The Vanta candidate list (docs/competitor-ideas.md, 2026-11-13).

The competitor-research run read Vanta's public marketing pages and produced
sourced ideas for ITDR; Sprinto and Drata returned HTTP 403 on every page, so
they contributed nothing. This pins that the repo's candidate list keeps every
candidate tied to a Vanta page that was actually fetched, that each one names
what it would touch, and that the list stays a list of candidates -- not a
commitment, not a plan change. Offline: reads tracked files only.
"""

from __future__ import annotations

import re
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
IDEAS = PROJECT_ROOT / "docs" / "competitor-ideas.md"
README = PROJECT_ROOT / "README.md"

HEADING = re.compile(r"^##\s+(T\d+)\s+—", flags=re.MULTILINE)


def _text() -> str:
    assert IDEAS.is_file(), "docs/competitor-ideas.md is missing"
    return IDEAS.read_text(encoding="utf-8")


def _candidates() -> dict[str, str]:
    """Map each T-number to its text block, up to the next candidate heading."""
    text = _text()
    matches = list(HEADING.finditer(text))
    assert matches, "no '## T<n> —' candidate headings in docs/competitor-ideas.md"
    blocks: dict[str, str] = {}
    for index, match in enumerate(matches):
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        blocks[match.group(1)] = text[match.start():end]
    return blocks


def test_the_list_names_its_research_provenance():
    text = _text()
    assert "Research date: 2026-11-13" in text
    assert "itdr-competitor-research" in text
    # Only Vanta gave facts; the other two vendors are recorded as blocked.
    assert "403" in text


def test_there_are_ten_candidates_in_order():
    assert list(_candidates()) == [f"T{n}" for n in range(1, 11)]


def test_every_candidate_cites_a_vanta_source():
    missing = [
        name
        for name, block in _candidates().items()
        if not re.search(r"https://www\.vanta\.com/\S+", block)
    ]
    assert not missing, f"candidates with no Vanta source URL: {missing}"


def test_every_candidate_names_its_files_and_why():
    missing = [
        name
        for name, block in _candidates().items()
        if "Files it would touch" not in block or "Why it fits" not in block
    ]
    assert not missing, f"candidates missing files/why: {missing}"


def test_the_list_stays_candidates_not_commitments():
    text = _text()
    assert "Candidates, not commitments" in text
    # The read-only and synthetic-data rules are restated, not relaxed.
    lowered = text.lower()
    assert "read-only" in lowered
    assert "synthetic data" in lowered


def test_readme_links_the_list():
    assert "docs/competitor-ideas.md" in README.read_text(encoding="utf-8")
