"""Tests for the optional public Splunk ``attack_data`` set (real-data-splunk).

Offline, no network, no key. The synthetic fixtures in ``data/fixtures/`` must
stay byte-identical: the importer writes only to ``data/fixtures_real/`` and
the tests generate their own copy under ``tmp_path`` so the suite never depends
on generated state.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))
sys.path.insert(0, str(PROJECT_ROOT / "scripts"))

import import_splunk_azuread as importer  # noqa: E402

from itdr_agent import fixture_store  # noqa: E402
from itdr_agent.fixture_store import _parse, load_fixtures  # noqa: E402

REAL_DIR = PROJECT_ROOT / "data" / "fixtures_real"
FIXTURE_FILES = (
    "sign_ins.jsonl",
    "risk_detections.jsonl",
    "alerts.jsonl",
    "users.jsonl",
    "directory_audits.jsonl",
    "ground_truth.jsonl",
    "NOTICE.md",
)


def _jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in Path(path).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@pytest.fixture(scope="module")
def real_dir(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("fixtures_real")
    importer.import_all(output_dir=out)
    return out


# --- importer output -------------------------------------------------------


def test_import_writes_expected_counts(real_dir: Path) -> None:
    assert len(_jsonl(real_dir / "sign_ins.jsonl")) == 31
    assert len(_jsonl(real_dir / "risk_detections.jsonl")) == 3
    assert len(_jsonl(real_dir / "alerts.jsonl")) == 3
    assert len(_jsonl(real_dir / "directory_audits.jsonl")) == 0
    assert (real_dir / "directory_audits.jsonl").read_text(encoding="utf-8") == ""
    assert len(_jsonl(real_dir / "ground_truth.jsonl")) == 3
    users = _jsonl(real_dir / "users.jsonl")
    source_upns = {
        record["userPrincipalName"]
        for name in ("sign_ins.jsonl", "risk_detections.jsonl")
        for record in _jsonl(real_dir / name)
    }
    assert {user["userPrincipalName"] for user in users} == source_upns
    assert len(users) == len(source_upns) == 31


def test_import_is_idempotent(tmp_path: Path) -> None:
    first, second = tmp_path / "a", tmp_path / "b"
    importer.import_all(output_dir=first)
    importer.import_all(output_dir=second)
    for name in FIXTURE_FILES:
        assert (first / name).read_bytes() == (second / name).read_bytes(), name


def test_all_upns_are_lowercase(real_dir: Path) -> None:
    for name in ("sign_ins.jsonl", "risk_detections.jsonl", "alerts.jsonl", "users.jsonl"):
        for record in _jsonl(real_dir / name):
            upn = record["userPrincipalName"]
            assert upn == upn.lower(), f"{name}: {upn}"


def test_user_profiles_invent_nothing(real_dir: Path) -> None:
    for user in _jsonl(real_dir / "users.jsonl"):
        assert set(user) == {
            "id",
            "userPrincipalName",
            "displayName",
            "department",
            "jobTitle",
            "manager",
            "hireDate",
            "accountEnabled",
        }
        assert user["department"] == user["jobTitle"] == "unknown"
        assert user["manager"] == user["hireDate"] == "unknown"
        assert user["accountEnabled"] is None
        assert user["displayName"]
        # Every source record carries a userId, so each profile has one.
        assert len(user["id"]) == 36


def test_sign_ins_sorted_by_time_then_id(real_dir: Path) -> None:
    records = _jsonl(real_dir / "sign_ins.jsonl")
    keys = [(record["createdDateTime"], record["id"]) for record in records]
    assert keys == sorted(keys)


def test_alerts_match_the_fixture_shape(real_dir: Path) -> None:
    ground_truth = {row["alert_id"]: row for row in _jsonl(real_dir / "ground_truth.jsonl")}
    alerts = _jsonl(real_dir / "alerts.jsonl")
    assert [alert["id"] for alert in alerts] == ["REAL_001", "REAL_002", "REAL_003"]
    assert [alert["userPrincipalName"] for alert in alerts] == [
        "ava.brown@splunkresearch.com",
        "lucas.martin@splunkresearch.com",
        "liam.johnson@splunkresearch.com",
    ]
    for alert in alerts:
        assert set(alert) == {
            "id",
            "createdDateTime",
            "userPrincipalName",
            "appDisplayName",
            "ipAddress",
            "location",
            "riskLevelAggregated",
            "riskState",
            "riskEventTypes_v2",
        }
        assert alert["appDisplayName"] == "unknown"
        assert "status" not in alert
        assert alert["riskLevelAggregated"] == "high"
        assert alert["riskState"] == "atRisk"
        assert alert["riskEventTypes_v2"] == ["maliciousIPAddress"]
        assert set(alert["location"]) == {
            "city",
            "state",
            "countryOrRegion",
            "geoCoordinates",
        }
        assert set(alert["location"]["geoCoordinates"]) == {"latitude", "longitude"}
        label = ground_truth[alert["id"]]
        assert label["scenario"] == "real_public_thin_data"
        assert label["expected_verdict"] == "INSUFFICIENT_DATA"
        assert label["expected_mitre"] == []
        assert label["is_benign"] is False


def test_notice_credits_the_license(real_dir: Path) -> None:
    text = (real_dir / "NOTICE.md").read_text(encoding="utf-8")
    for needle in (
        "splunk/attack_data",
        "Apache-2.0",
        "Copyright Splunk Inc.",
        "T1110.003",
        "lowercas",
        "not a real tenant",
    ):
        assert needle in text, needle


def test_synthetic_fixtures_are_untouched(tmp_path: Path) -> None:
    fixtures = PROJECT_ROOT / "data" / "fixtures"
    before = {path.name: path.read_bytes() for path in fixtures.glob("*.jsonl")}
    importer.import_all(output_dir=tmp_path / "out")
    after = {path.name: path.read_bytes() for path in fixtures.glob("*.jsonl")}
    assert before == after
    assert "ALERT_001" not in (tmp_path / "out" / "alerts.jsonl").read_text(
        encoding="utf-8"
    )


# --- fixture store ---------------------------------------------------------


def test_env_unset_loads_the_default_synthetic_set(monkeypatch) -> None:
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures()
    assert [alert["id"] for alert in store.alerts] == [
        f"ALERT_{number:03d}" for number in range(1, 11)
    ]
    assert store.risk_detections == []


def test_env_set_loads_the_real_set(monkeypatch, real_dir: Path) -> None:
    monkeypatch.setenv("ITDR_FIXTURES_DIR", str(real_dir))
    store = load_fixtures()
    assert [alert["id"] for alert in store.alerts] == ["REAL_001", "REAL_002", "REAL_003"]
    assert len(store.sign_ins) == 31
    assert len(store.risk_detections) == 3
    assert store.users[0]["userPrincipalName"].endswith("@splunkresearch.com")


def test_env_set_missing_required_file_raises(monkeypatch, real_dir: Path, tmp_path: Path) -> None:
    partial = tmp_path / "partial"
    partial.mkdir()
    for name in ("users.jsonl", "sign_ins.jsonl", "alerts.jsonl"):
        (partial / name).write_bytes((real_dir / name).read_bytes())
    monkeypatch.setenv("ITDR_FIXTURES_DIR", str(partial))
    with pytest.raises(fixture_store.FixtureNotFoundError):
        load_fixtures()


def test_risk_report_comes_from_detections_without_sign_ins(monkeypatch, real_dir: Path) -> None:
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    # ava.brown's only sign-in is far outside the window, but she has a detection.
    assert store.sign_in_history("ava.brown@splunkresearch.com", 168) == []
    report = store.risky_user_report("ava.brown@splunkresearch.com")
    assert report is not None
    assert report["riskLevel"] == "high"
    assert report["riskState"] == "atRisk"
    assert report["riskDetail"] == "none"
    assert report["riskLastUpdatedDateTime"] == "2023-08-02T13:08:44.445Z"
    assert store.risky_user_report("nobody@example.com") is None


def test_store_now_counts_detections(monkeypatch, real_dir: Path) -> None:
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    assert store.now == _parse("2023-08-01T19:55:31.776Z")


# --- timestamp parsing -----------------------------------------------------


def test_parse_handles_real_timestamps() -> None:
    seven_digits = _parse("2023-06-16T18:10:11.0181645+00:00")
    assert seven_digits.tzinfo is not None
    assert seven_digits.microsecond == 18164
    one_digit_hour = _parse("2023-08-02T9:12:15.353Z")
    assert one_digit_hour.year == 2023 and one_digit_hour.hour == 9


@pytest.mark.skipif(not REAL_DIR.exists(), reason="optional real set not generated")
def test_generated_real_fixtures_are_a_fresh_render(tmp_path: Path) -> None:
    """The working-tree set must be exactly what the importer writes (no edits)."""
    importer.import_all(output_dir=tmp_path / "out")
    for name in FIXTURE_FILES:
        assert (REAL_DIR / name).read_bytes() == (tmp_path / "out" / name).read_bytes(), name


# --- the source carries no sign-in result ----------------------------------


def test_real_alerts_carry_no_invented_status(real_dir: Path) -> None:
    """A risk detection has no sign-in result, so the alert must not invent one."""
    for alert in _jsonl(real_dir / "alerts.jsonl"):
        assert "status" not in alert, alert["id"]


def test_real_alert_card_never_claims_success(real_dir: Path) -> None:
    """Card, summary and incident note must not say a sign-in succeeded."""
    from types import SimpleNamespace

    from itdr_agent import summary
    from itdr_agent.schemas import AdjudicatorOutput

    report = AdjudicatorOutput(
        verdict="INSUFFICIENT_DATA",
        confidence=0.4,
        narrative="Thin evidence.",
        containment_steps=[],
        recommended_actions=[],
        mitre_techniques_observed=[],
        audit_notes="",
    )
    dossier = SimpleNamespace(
        mitre_attack_evidence={},
        sign_in_history=[],
        directory_audits=[],
        user_profile={},
    )
    result = SimpleNamespace(report=report, dossier=dossier)
    for alert in _jsonl(real_dir / "alerts.jsonl"):
        texts = [
            summary.short_summary(alert),
            summary.alert_line(alert),
            summary.what_happened(alert, report, dossier),
            "\n".join(summary.ticket_lines(alert, report, dossier)),
            summary.incident_note(alert, result),
        ]
        for text in texts:
            assert "successful" not in text.lower(), f"{alert['id']}: {text}"
        assert "Not in the data (risk detection only)" in summary.short_summary(alert)
