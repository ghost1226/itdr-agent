"""Tests for the optional public Splunk ``attack_data`` set (real-data-splunk).

Offline, no network, no key. The synthetic fixtures in ``data/fixtures/`` must
stay byte-identical: the importer writes only to ``data/fixtures_real/`` and
the tests generate their own copy under ``tmp_path`` so the suite never depends
on generated state.
"""

from __future__ import annotations

import hashlib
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
    assert len(_jsonl(real_dir / "sign_ins.jsonl")) == 46
    assert len(_jsonl(real_dir / "risk_detections.jsonl")) == 3
    assert len(_jsonl(real_dir / "alerts.jsonl")) == 4
    assert len(_jsonl(real_dir / "directory_audits.jsonl")) == 0
    assert (real_dir / "directory_audits.jsonl").read_text(encoding="utf-8") == ""
    assert len(_jsonl(real_dir / "ground_truth.jsonl")) == 4
    users = _jsonl(real_dir / "users.jsonl")
    source_upns = {
        record["userPrincipalName"]
        for name in ("sign_ins.jsonl", "risk_detections.jsonl")
        for record in _jsonl(real_dir / name)
    }
    assert {user["userPrincipalName"] for user in users} == source_upns
    assert len(users) == len(source_upns) == 32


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
    assert [alert["id"] for alert in alerts] == [
        "REAL_001",
        "REAL_002",
        "REAL_003",
        "REAL_004",
    ]
    detection_alerts = alerts[:3]
    assert [alert["userPrincipalName"] for alert in detection_alerts] == [
        "ava.brown@splunkresearch.com",
        "lucas.martin@splunkresearch.com",
        "liam.johnson@splunkresearch.com",
    ]
    for alert in detection_alerts:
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
        "T1110.001",
        "azure_ad_successful_authentication_from_different_ips",
        "derived from the sign-ins",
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
    assert [alert["id"] for alert in store.alerts] == [
        "REAL_001",
        "REAL_002",
        "REAL_003",
        "REAL_004",
    ]
    assert len(store.sign_ins) == 46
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
    for alert in _jsonl(real_dir / "alerts.jsonl")[:3]:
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
    for alert in _jsonl(real_dir / "alerts.jsonl")[:3]:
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


# --- the third source: successful sign-ins from two IPs --------------------

THIRD_SOURCE = (
    PROJECT_ROOT
    / "data"
    / "sources"
    / "splunk_attack_data"
    / "azure_ad_successful_authentication_from_different_ips-azuread.log"
)


def _third_source_signins() -> list[dict]:
    return importer._properties(
        importer.DEFAULT_SOURCE_DIR / importer.SUCCESSFUL_TWO_IPS_LOG,
        lowercase_upn=True,
    )


def test_source_file_sha256_is_pinned() -> None:
    """The third source is the pinned public file, byte for byte."""
    data = THIRD_SOURCE.read_bytes()
    assert len(data) == 58284
    assert hashlib.sha256(data).hexdigest() == (
        "7de7bf2e60ee2746ab4cabfb714ffc42e7a1d839e7b5f33b2b0d07f228266a86"
    )


def test_derivation_picks_the_first_ip_change() -> None:
    """The first success whose IP differs from an earlier success."""
    record = importer._first_ip_change_signin(_third_source_signins())
    assert record is not None
    assert record["createdDateTime"] == "2023-01-24T23:15:19.2289311+00:00"
    assert record["userPrincipalName"] == "user30@splunkresearch.com"
    assert record["appDisplayName"] == "Azure Portal"
    assert record["ipAddress"] == "35.1.2.153"
    assert record["status"]["errorCode"] == 0


def test_derivation_sorts_before_choosing() -> None:
    """The source is newest-first; the rule must read oldest-first."""
    records = [
        {
            "id": "late",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:02:00Z",
            "ipAddress": "10.0.0.2",
            "status": {"errorCode": 0},
        },
        {
            "id": "early",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:00:00Z",
            "ipAddress": "10.0.0.1",
            "status": {"errorCode": 0},
        },
    ]
    assert importer._first_ip_change_signin(records)["id"] == "late"


def test_derivation_returns_nothing_for_one_ip() -> None:
    one_ip = [
        {
            "id": "a",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:00:00Z",
            "ipAddress": "10.0.0.1",
            "status": {"errorCode": 0},
        },
        {
            "id": "b",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:01:00Z",
            "ipAddress": "10.0.0.1",
            "status": {"errorCode": 0},
        },
    ]
    assert importer._first_ip_change_signin(one_ip) is None
    # A failed attempt from another IP is not an earlier successful sign-in.
    failed_elsewhere = [
        {
            "id": "a",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:00:00Z",
            "ipAddress": "10.0.0.1",
            "status": {"errorCode": 50140},
        },
        {
            "id": "b",
            "userPrincipalName": "u@x.com",
            "createdDateTime": "2023-01-01T00:01:00Z",
            "ipAddress": "10.0.0.2",
            "status": {"errorCode": 0},
        },
    ]
    assert importer._first_ip_change_signin(failed_elsewhere) is None


def test_real_004_is_derived_from_the_sign_in(real_dir: Path) -> None:
    """REAL_004 copies one real sign-in; no risk is invented."""
    alert = {a["id"]: a for a in _jsonl(real_dir / "alerts.jsonl")}["REAL_004"]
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
        "status",
    }
    assert alert["createdDateTime"] == "2023-01-24T23:15:19.2289311+00:00"
    assert alert["userPrincipalName"] == "user30@splunkresearch.com"
    assert alert["appDisplayName"] == "Azure Portal"
    assert alert["ipAddress"] == "35.1.2.153"
    assert alert["location"]["city"] == "Boardman"
    assert alert["location"]["state"] == "Oregon"
    assert alert["location"]["countryOrRegion"] == "US"
    assert alert["riskEventTypes_v2"] == []
    assert alert["riskLevelAggregated"] == "none"
    assert alert["riskState"] == "none"
    assert alert["status"]["errorCode"] == 0


def test_real_001_to_003_alerts_are_unchanged(real_dir: Path) -> None:
    """The detection-derived lines must not move when a derived alert is added."""
    lines = (real_dir / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert hashlib.sha256("\n".join(lines[:3]).encode()).hexdigest() == (
        "511f7e01d2c604a872576f9776ec7023550b403f46e25b0c8788586d85c7aa74"
    )


def test_real_004_ground_truth_has_no_invented_verdict(real_dir: Path) -> None:
    """The source labels nothing here, so the row must not pick a verdict."""
    rows = {row["alert_id"]: row for row in _jsonl(real_dir / "ground_truth.jsonl")}
    assert set(rows) == {"REAL_001", "REAL_002", "REAL_003", "REAL_004"}
    row = rows["REAL_004"]
    assert row["scenario"] == "real_public_successful_signin_two_ips"
    assert row["expected_verdict"] is None
    assert row["is_benign"] is None
    assert row["expected_mitre"] == []
    assert row["label_source"]


def test_real_004_card_reports_the_real_success(real_dir: Path) -> None:
    """The derived alert carries the record's real status, so the card says so."""
    from itdr_agent import summary

    alert = {a["id"]: a for a in _jsonl(real_dir / "alerts.jsonl")}["REAL_004"]
    assert summary.stage(alert) == "Successful (session created)"
    assert "Successful (session created)" in summary.short_summary(alert)


# --- the look-back window is anchored at the alert --------------------------


def test_window_anchor_reads_from_the_alert(real_dir: Path, monkeypatch) -> None:
    """The store's newest event is 2023-08-01; REAL_004's alert is 2023-01-24."""
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    upn = "user30@splunkresearch.com"
    assert store.sign_in_history(upn, 168) == []
    with fixture_store.window_anchored_at("2023-01-24T23:15:19.2289311+00:00"):
        assert len(store.sign_in_history(upn, 168)) == 15


def test_window_anchor_is_scoped(real_dir: Path, monkeypatch) -> None:
    """The anchor is a context, not a permanent change to the store."""
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    upn = "user30@splunkresearch.com"
    with fixture_store.window_anchored_at("2023-01-24T23:15:19.2289311+00:00"):
        assert len(store.sign_in_history(upn, 168)) == 15
    assert store.sign_in_history(upn, 168) == []


def test_window_upper_edge_keeps_events_after_the_alert(real_dir: Path, monkeypatch) -> None:
    """The lower edge moves to the alert; the upper edge stays at the store's now."""
    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    upn = "user30@splunkresearch.com"
    with fixture_store.window_anchored_at("2023-01-24T23:13:31.9430219+00:00"):
        assert len(store.sign_in_history(upn, 1)) == 15


def test_orchestrator_anchors_real_004(real_dir: Path, monkeypatch, tmp_path) -> None:
    """A run on REAL_004 sees its own 15 sign-ins, not the store's clock."""
    from itdr_agent.adjudicator import Adjudicator
    from itdr_agent.human import ScriptedReviewer
    from itdr_agent.investigator import Investigator
    from itdr_agent.orchestrator import Orchestrator

    class _FinalInvestigator:
        def next_action(self, _messages):
            return {"action": "final"}

    class _ScriptedAdjudicator:
        def complete(self, _messages):
            return json.dumps(
                {
                    "verdict": "SUSPICIOUS",
                    "confidence": 0.75,
                    "narrative": "Two successful sign-ins from different places.",
                    "containment_steps": [],
                    "recommended_actions": [],
                    "mitre_techniques_observed": [],
                    "audit_notes": "",
                }
            )

    monkeypatch.delenv("ITDR_FIXTURES_DIR", raising=False)
    store = load_fixtures(real_dir)
    monkeypatch.setattr(fixture_store, "_STORE", store)
    alert = {a["id"]: a for a in store.alerts}["REAL_004"]
    run = Orchestrator(
        Investigator(_FinalInvestigator()),
        Adjudicator(_ScriptedAdjudicator()),
        ScriptedReviewer(),
        audit_log=tmp_path / "audit.jsonl",
        mode="offline",
    )
    result = run.run(alert)
    # The source repeats 4 lines (15 lines, 11 distinct ids); the dossier keeps
    # one copy of each event, so all 11 of the user's sign-ins are present.
    assert len(result.dossier.sign_in_history) == 11
    assert result.report.verdict.value == "SUSPICIOUS"
