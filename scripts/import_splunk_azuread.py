#!/usr/bin/env python3
"""Import the public Splunk ``attack_data`` Azure AD logs into fixtures.

Source: ``github.com/splunk/attack_data`` (Apache-2.0), technique
``T1110.003`` — password spraying. The two source logs are public, anonymized
test data, not a real tenant (AGENTS.md rule 1).

Reads (committed under ``data/sources/splunk_attack_data/``):

* ``password_spraying_azuread-azuread_signin.log`` — 31 Azure Monitor JSON
  lines, category ``SignInLogs``; the Graph sign-in object is each line's
  ``properties``.
* ``azuread_highrisk-azure-audit.log`` — 3 Azure Monitor JSON lines, category
  ``UserRiskEvents``; ``properties`` is an Identity Protection risk detection.

Writes ``data/fixtures_real/``:

* ``sign_ins.jsonl`` — the 31 ``properties`` objects, UPN lowercased, sorted
  by ``createdDateTime`` then ``id``.
* ``risk_detections.jsonl`` — the 3 ``properties`` objects, UPN lowercased, in
  source order.
* ``alerts.jsonl`` — one alert per detection (``REAL_001``..``REAL_003``), in
  the same shape as ``data/fixtures/alerts.jsonl``.
* ``users.jsonl`` — one bare profile per distinct UPN; invented fields are
  the string ``unknown`` (or ``null``), never a guess.
* ``directory_audits.jsonl`` — empty (the source has no directory audits).
* ``ground_truth.jsonl`` — one label row per alert.
* ``NOTICE.md`` — source, license credit, and what the importer changed.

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

SCENARIO = "real_public_thin_data"
EXPECTED_VERDICT = "INSUFFICIENT_DATA"
UNKNOWN = "unknown"

NOTICE_LINES = [
    "# NOTICE — public Splunk attack_data fixtures",
    "",
    "`data/fixtures_real/` is generated from two public, anonymized log files",
    "from [Splunk `attack_data`](https://github.com/splunk/attack_data),",
    "technique T1110.003 (Brute Force: Password Spraying):",
    "",
    "- `data/sources/splunk_attack_data/password_spraying_azuread-azuread_signin.log`",
    "- `data/sources/splunk_attack_data/azuread_highrisk-azure-audit.log`",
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


def _ground_truth(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "alert_id": alert["id"],
            "scenario": SCENARIO,
            "expected_verdict": EXPECTED_VERDICT,
            "expected_mitre": [],
            "is_benign": False,
        }
        for alert in alerts
    ]


def import_all(
    source_dir: str | Path = DEFAULT_SOURCE_DIR,
    output_dir: str | Path = DEFAULT_OUTPUT_DIR,
) -> dict[str, Path]:
    """Import the two public logs and write ``data/fixtures_real/``."""
    source_dir = Path(source_dir)
    output_dir = Path(output_dir)

    sign_ins = _properties(source_dir / SIGNIN_LOG, lowercase_upn=True)
    sign_ins.sort(key=lambda record: (record["createdDateTime"], record["id"]))
    detections = _properties(source_dir / RISK_LOG, lowercase_upn=True)
    alerts = [
        _alert_from_detection(detection, number)
        for number, detection in enumerate(detections, start=1)
    ]

    outputs = {
        "sign_ins.jsonl": [json.dumps(record) for record in sign_ins],
        "risk_detections.jsonl": [json.dumps(record) for record in detections],
        "alerts.jsonl": [json.dumps(record) for record in alerts],
        "users.jsonl": [
            json.dumps(record) for record in _build_users(sign_ins, detections)
        ],
        "directory_audits.jsonl": [],
        "ground_truth.jsonl": [
            json.dumps(record) for record in _ground_truth(alerts)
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
