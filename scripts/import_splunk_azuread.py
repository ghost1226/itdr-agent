#!/usr/bin/env python3
"""Import the public Splunk ``attack_data`` Azure AD logs into fixtures.

Source: ``github.com/splunk/attack_data`` (Apache-2.0), techniques
``T1110.003`` (password spraying) and ``T1110.001`` (password guessing). The
three source logs are public, anonymized test data, not a real tenant
(AGENTS.md rule 1).

Reads (committed under ``data/sources/splunk_attack_data/``):

* ``password_spraying_azuread-azuread_signin.log`` — 31 Azure Monitor JSON
  lines, category ``SignInLogs``; the Graph sign-in object is each line's
  ``properties``.
* ``azuread_highrisk-azure-audit.log`` — 3 Azure Monitor JSON lines, category
  ``UserRiskEvents``; ``properties`` is an Identity Protection risk detection.
* ``azure_ad_successful_authentication_from_different_ips-azuread.log`` — 15
  Azure Monitor JSON lines, category ``SignInLogs``, one user signing in from
  two IPs; the sign-in object is each line's ``properties``.

Writes ``data/fixtures_real/``:

* ``sign_ins.jsonl`` — the 46 ``properties`` objects (31 + 15), UPN
  lowercased, sorted by ``createdDateTime`` then ``id``.
* ``risk_detections.jsonl`` — the 3 ``properties`` objects, UPN lowercased, in
  source order.
* ``alerts.jsonl`` — ``REAL_001``..``REAL_003``, one per risk detection, in
  the same shape as ``data/fixtures/alerts.jsonl``; ``REAL_004`` is derived
  from the sign-ins: the first successful sign-in whose IP differs from an
  earlier successful sign-in by the same user.
* ``users.jsonl`` — one bare profile per distinct UPN; invented fields are
  the string ``unknown`` (or ``null``), never a guess.
* ``directory_audits.jsonl`` — empty (the source has no directory audits).
* ``ground_truth.jsonl`` — one label row per alert; ``REAL_004``'s row names
  a new scenario and carries no verdict, because the source labels nothing.
* ``NOTICE.md`` — source, license credit, what the importer changed, and how
  ``REAL_004`` was derived from the sign-ins.

Deterministic, stdlib only. Running it twice gives byte-identical output.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SOURCE_DIR = PROJECT_ROOT / "data" / "sources" / "splunk_attack_data"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "data" / "fixtures_real"

SIGNIN_LOG = "password_spraying_azuread-azuread_signin.log"
RISK_LOG = "azuread_highrisk-azure-audit.log"
SUCCESSFUL_TWO_IPS_LOG = (
    "azure_ad_successful_authentication_from_different_ips-azuread.log"
)

SCENARIO = "real_public_thin_data"
EXPECTED_VERDICT = "INSUFFICIENT_DATA"
DERIVED_SCENARIO = "real_public_successful_signin_two_ips"
UNKNOWN = "unknown"

NOTICE_LINES = [
    "# NOTICE — public Splunk attack_data fixtures",
    "",
    "`data/fixtures_real/` is generated from three public, anonymized log files",
    "from [Splunk `attack_data`](https://github.com/splunk/attack_data):",
    "",
    "- technique T1110.003 (Brute Force: Password Spraying):",
    "  - `data/sources/splunk_attack_data/password_spraying_azuread-azuread_signin.log`",
    "  - `data/sources/splunk_attack_data/azuread_highrisk-azure-audit.log`",
    "- technique T1110.001 (Brute Force: Password Guessing):",
    "  - `data/sources/splunk_attack_data/azure_ad_successful_authentication_from_different_ips-azuread.log`",
    "",
    "Licensed under the Apache License, Version 2.0 (Apache-2.0).",
    "Copyright Splunk Inc.",
    "",
    "These are public anonymized test logs, not a real tenant and not work data.",
    "",
    "## What the importer changed",
    "",
    "- Every `userPrincipalName` is lowercased (the risk-detection file used",
    "  `Ava.Brown@...` where the sign-in file used lowercase).",
    "- `alerts.jsonl`, `users.jsonl` and `ground_truth.jsonl` are derived by",
    "  `scripts/import_splunk_azuread.py`; the source logs have no alert or",
    "  label records.",
    "- `REAL_001`–`REAL_003` come from the three risk detections. `REAL_004` is",
    "  derived from the sign-ins: the first successful sign-in (errorCode 0)",
    "  whose IP differs from an earlier successful sign-in by the same user.",
    "  Its fields are copied from that record, its risk list is empty and its",
    "  risk level is the record's own `none`. It is marked as derived here, not",
    "  in a field, so the alert carries only Graph fields.",
    "- A profile `id` is the source `userId`; when a UPN appears in both files",
    "  the risk-detection `userId` is kept.",
    "- No other field is altered.",
    "",
    "Regenerate with `python scripts/import_splunk_azuread.py`.",
    "",
    "This optional set is **not used in the evaluation numbers** (`eval/`); the",
    "synthetic set in `data/fixtures/` stays the default and the only source of",
    "the scores. See the README.",
    "",
]


def _read_records(path: Path) -> list[dict[str, Any]]:
    """Read JSON-lines, keeping only non-empty lines."""
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8", newline="\n") as handle:
        for line in handle:
            if line.strip():
                records.append(json.loads(line))
    return records


def _write_lines(path: Path, lines: list[str]) -> None:
    """Write UTF-8 with LF endings on every OS (byte-identical regeneration)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(line + "\n")


def _properties(path: Path, *, lowercase_upn: bool) -> list[dict[str, Any]]:
    """Return each record's ``properties``, optionally lowercasing the UPN."""
    records = []
    for record in _read_records(path):
        properties = dict(record["properties"])
        if lowercase_upn and "userPrincipalName" in properties:
            properties["userPrincipalName"] = properties["userPrincipalName"].lower()
        records.append(properties)
    return records


def _alert_from_detection(detection: dict[str, Any], number: int) -> dict[str, Any]:
    """Shape one risk detection into the fixture alert record.

    A risk detection carries no sign-in result, so status is not in the alert:
    absence is the honest marker. Inventing ``errorCode: 0`` would claim a
    successful sign-in the source never recorded.
    """
    location = detection.get("location") or {}
    coordinates = location.get("geoCoordinates") or {}
    return {
        "id": f"REAL_{number:03d}",
        "createdDateTime": detection["activityDateTime"],
        "userPrincipalName": detection["userPrincipalName"],
        "appDisplayName": UNKNOWN,
        "ipAddress": detection["ipAddress"],
        "location": {
            "city": location.get("city", ""),
            "state": location.get("state", ""),
            "countryOrRegion": location.get("countryOrRegion", ""),
            "geoCoordinates": {
                "latitude": coordinates.get("latitude", 0.0),
                "longitude": coordinates.get("longitude", 0.0),
            },
        },
        "riskLevelAggregated": detection["riskLevel"],
        "riskState": detection["riskState"],
        "riskEventTypes_v2": [detection["riskEventType"]],
    }


def _first_ip_change_signin(sign_ins: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The first successful sign-in whose IP differs from an earlier success.

    The source lines are newest-first, so sort by time first. Only a sign-in
    with ``status.errorCode`` 0 counts: a failed attempt from another IP is
    not an earlier successful sign-in. Returns ``None`` when no user signs in
    successfully from a second IP.
    """
    seen_ips: dict[str, set[str]] = {}
    for record in sorted(sign_ins, key=lambda r: (r["createdDateTime"], r["id"])):
        status = record.get("status") or {}
        if status.get("errorCode") != 0:
            continue
        upn = record["userPrincipalName"]
        ip = record.get("ipAddress")
        earlier = seen_ips.setdefault(upn, set())
        if ip and ip not in earlier:
            if earlier:
                return record
            earlier.add(ip)
    return None


def _alert_from_signin(record: dict[str, Any], number: int) -> dict[str, Any]:
    """Shape one sign-in into the fixture alert record (``REAL_004``).

    Every field is copied from the real record, including its ``status``: the
    sign-in really did succeed, so the status is data, not a claim. The risk
    list stays empty and the risk level stays the record's own ``none`` —
    nothing about the two IPs is invented.
    """
    location = record.get("location") or {}
    coordinates = location.get("geoCoordinates") or {}
    alert = {
        "id": f"REAL_{number:03d}",
        "createdDateTime": record["createdDateTime"],
        "userPrincipalName": record["userPrincipalName"],
        "appDisplayName": record.get("appDisplayName") or UNKNOWN,
        "ipAddress": record["ipAddress"],
        "location": {
            "city": location.get("city", ""),
            "state": location.get("state", ""),
            "countryOrRegion": location.get("countryOrRegion", ""),
            "geoCoordinates": {
                "latitude": coordinates.get("latitude", 0.0),
                "longitude": coordinates.get("longitude", 0.0),
            },
        },
        "riskLevelAggregated": record.get("riskLevelAggregated") or "none",
        "riskState": record.get("riskState") or "none",
        "riskEventTypes_v2": list(record.get("riskEventTypes_v2") or []),
    }
    if record.get("status") is not None:
        alert["status"] = dict(record["status"])
    return alert


def _profile(record: dict[str, Any]) -> dict[str, Any]:
    """A bare user profile; fields the source does not carry are ``unknown``."""
    return {
        "id": record.get("userId") or "",
        "userPrincipalName": record["userPrincipalName"],
        "displayName": record.get("userDisplayName", ""),
        "department": UNKNOWN,
        "jobTitle": UNKNOWN,
        "manager": UNKNOWN,
        "hireDate": UNKNOWN,
        "accountEnabled": None,
    }


def _build_users(
    sign_ins: list[dict[str, Any]], detections: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    profiles: dict[str, dict[str, Any]] = {}
    for record in sign_ins:
        profiles[record["userPrincipalName"]] = _profile(record)
    for record in detections:
        # The detection is the alert source, so its userId wins for a UPN in
        # both files; every other field agrees.
        profiles[record["userPrincipalName"]] = _profile(record)
    return [profiles[upn] for upn in sorted(profiles)]


def _ground_truth(
    detection_alerts: list[dict[str, Any]], derived_alert: dict[str, Any] | None
) -> list[dict[str, Any]]:
    rows = [
        {
            "alert_id": alert["id"],
            "scenario": SCENARIO,
            "expected_verdict": EXPECTED_VERDICT,
            "expected_mitre": [],
            "is_benign": False,
        }
        for alert in detection_alerts
    ]
    if derived_alert is not None:
        # The source labels nothing for a derived alert. A verdict here would
        # be invented, so the row names the new scenario and says so.
        rows.append(
            {
                "alert_id": derived_alert["id"],
                "scenario": DERIVED_SCENARIO,
                "expected_verdict": None,
                "expected_mitre": [],
                "is_benign": None,
                "label_source": "none: the source labels no derived sign-in",
            }
        )
    return rows


def import_all(
    source_dir: str | Path = DEFAULT_SOURCE_DIR,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
) -> dict[str, Path]:
    """Import the two public logs and write ``data/fixtures_real/``."""
    source_dir = Path(source_dir)
    output_dir = Path(output_dir)

    third_sign_ins = _properties(source_dir / SUCCESSFUL_TWO_IPS_LOG, lowercase_upn=True)
    sign_ins = _properties(source_dir / SIGNIN_LOG, lowercase_upn=True)
    sign_ins += third_sign_ins
    sign_ins.sort(key=lambda record: (record["createdDateTime"], record["id"]))
    detections = _properties(source_dir / RISK_LOG, lowercase_upn=True)
    detection_alerts = [
        _alert_from_detection(detection, number)
        for number, detection in enumerate(detections, start=1)
    ]
    derived = _first_ip_change_signin(third_sign_ins)
    derived_alert = (
        _alert_from_signin(derived, len(detection_alerts) + 1)
        if derived is not None
        else None
    )
    alerts = detection_alerts + ([derived_alert] if derived_alert else [])

    outputs = {
        "sign_ins.jsonl": [json.dumps(record) for record in sign_ins],
        "risk_detections.jsonl": [json.dumps(record) for record in detections],
        "alerts.jsonl": [json.dumps(record) for record in alerts],
        "users.jsonl": [
            json.dumps(record) for record in _build_users(sign_ins, detections)
        ],
        "directory_audits.jsonl": [],
        "ground_truth.jsonl": [
            json.dumps(record)
            for record in _ground_truth(detection_alerts, derived_alert)
        ],
        "NOTICE.md": list(NOTICE_LINES),
    }
    written: dict[str, Path] = {}
    for name, lines in outputs.items():
        path = output_dir / name
        _write_lines(path, lines)
        written[name] = path
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--source-dir", default=str(DEFAULT_SOURCE_DIR))
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR))
    args = parser.parse_args(argv)
    written = import_all(args.source_dir, args.output_dir)
    for name, path in written.items():
        print(f"wrote {path} ({path.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
