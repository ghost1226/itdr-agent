"""Checkpoint 3 — Fixture store for the simulated Graph layer.

Loads the committed synthetic JSONL fixtures once and answers lookups in
memory. If the fixtures are absent (fresh clone), it regenerates them from
the deterministic seed instead of failing.
"""

from __future__ import annotations

import json
import os
import re
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from . import data_generator

FIXTURE_NAMES = ("users", "sign_ins", "directory_audits", "alerts")
OPTIONAL_FIXTURE_NAME = "risk_detections"
FIXTURES_ENV_VAR = "ITDR_FIXTURES_DIR"
DEFAULT_FIXTURES_DIR = Path(__file__).resolve().parent.parent / "data" / "fixtures"

# Real public logs (Splunk attack_data) carry timestamps that Python's
# fromisoformat rejects as-is: 7 fractional digits, and one-digit hours
# (e.g. 2023-08-02T9:12:15.353Z). Normalise both before parsing.
_ONE_DIGIT_HOUR = re.compile(r"T(\d):")
_EXTRA_FRACTION_DIGITS = re.compile(r"(\.\d{6})\d+")


class FixtureNotFoundError(FileNotFoundError):
    """A required fixture file is missing while ITDR_FIXTURES_DIR is set."""


def _parse(ts: str) -> datetime:
    text = ts.strip().replace("Z", "+00:00")
    text = _ONE_DIGIT_HOUR.sub(r"T0\1:", text)
    text = _EXTRA_FRACTION_DIGITS.sub(r"\1", text)
    return datetime.fromisoformat(text)


# A run's look-back window is anchored at the alert being investigated, not at
# the store's newest event. The anchor is thread-local: a GUI batch can park one
# run on a human question while another runs on its own thread, and each must
# keep its own window. The orchestrator sets it for the length of one run.
_WINDOW = threading.local()


def window_anchor() -> datetime | None:
    """The alert time this thread's look-back window is anchored at."""
    return getattr(_WINDOW, "anchor", None)


def set_window_anchor(anchor: str | datetime | None) -> None:
    """Anchor this thread's look-back window; ``None`` restores the store clock."""
    _WINDOW.anchor = _parse(anchor) if isinstance(anchor, str) else anchor


@contextmanager
def window_anchored_at(anchor: str | datetime | None) -> Iterator[None]:
    """Anchor the window for the duration of the block, then restore it."""
    previous = window_anchor()
    set_window_anchor(anchor)
    try:
        yield
    finally:
        set_window_anchor(previous)


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


class FixtureStore:
    """In-memory view of the synthetic tenant."""

    def __init__(
        self,
        users: list[dict[str, Any]],
        sign_ins: list[dict[str, Any]],
        directory_audits: list[dict[str, Any]],
        alerts: list[dict[str, Any]],
        risk_detections: list[dict[str, Any]] | None = None,
    ) -> None:
        self.users = users
        self.sign_ins = sign_ins
        self.directory_audits = directory_audits
        self.alerts = alerts
        self.risk_detections = list(risk_detections) if risk_detections else []

        self._users_by_upn = {u["userPrincipalName"]: u for u in users}
        self._sign_ins_by_upn: dict[str, list[dict[str, Any]]] = {}
        for event in sign_ins:
            self._sign_ins_by_upn.setdefault(event["userPrincipalName"], []).append(
                event
            )
        self._detections_by_upn: dict[str, list[dict[str, Any]]] = {}
        for detection in self.risk_detections:
            self._detections_by_upn.setdefault(
                detection["userPrincipalName"], []
            ).append(detection)
        self._devices: dict[str, dict[str, Any]] = {
            event["deviceDetail"]["deviceId"]: event["deviceDetail"]
            for event in sign_ins
        }
        self.now = self._compute_now()

    def _compute_now(self) -> datetime:
        """Deterministic 'current' time: the newest event in the store."""
        stamps = [_parse(e["createdDateTime"]) for e in self.sign_ins]
        stamps += [_parse(a["activityDateTime"]) for a in self.directory_audits]
        stamps += [_parse(d["activityDateTime"]) for d in self.risk_detections]
        if not stamps:
            return datetime.now(timezone.utc)
        return max(stamps)

    # --- lookups -----------------------------------------------------------

    def get_user(self, upn: str) -> dict[str, Any] | None:
        return self._users_by_upn.get(upn)

    def _window_start(self, hours: int) -> datetime:
        """The lower edge of the look-back window.

        Measured from the alert under investigation when a run has anchored
        the window (``window_anchored_at``), else from the store's newest event.
        The upper edge stays the store's clock: evidence that arrived after the
        alert is still evidence about the same user.
        """
        anchor = window_anchor() or self.now
        return anchor - timedelta(hours=hours)

    def sign_in_history(self, upn: str, hours: int) -> list[dict[str, Any]]:
        events = self._sign_ins_by_upn.get(upn, [])
        cutoff = self._window_start(hours)
        return [e for e in events if _parse(e["createdDateTime"]) >= cutoff]

    def get_device(self, device_id: str) -> dict[str, Any] | None:
        return self._devices.get(device_id)

    def get_directory_audits(self, upn: str, hours: int) -> list[dict[str, Any]]:
        cutoff = self._window_start(hours)
        return [
            a
            for a in self.directory_audits
            if _parse(a["activityDateTime"]) >= cutoff and self._audit_touches(a, upn)
        ]

    @staticmethod
    def _audit_touches(audit: dict[str, Any], upn: str) -> bool:
        for target in audit.get("targetResources", []):
            if target.get("userPrincipalName") == upn:
                return True
        initiated = audit.get("initiatedBy", {}).get("user", {})
        return initiated.get("userPrincipalName") == upn

    def risky_user_report(self, upn: str) -> dict[str, Any] | None:
        detections = self._detections_by_upn.get(upn)
        if detections:
            # The real set has detections but (in-window) no sign-ins; a user
            # with detections still gets a report.
            return self._report_from_detections(upn, detections)
        events = self._sign_ins_by_upn.get(upn)
        if not events:
            return None
        rank = {"none": 0, "low": 1, "medium": 2, "high": 3}
        worst = max(events, key=lambda e: rank.get(e["riskLevelAggregated"], 0))
        states = [e["riskState"] for e in events]
        if "atRisk" in states:
            risk_state = "atRisk"
        elif "remediated" in states:
            risk_state = "remediated"
        else:
            risk_state = "none"
        user = self._users_by_upn.get(upn, {})
        return {
            "id": user.get("id", ""),
            "userDisplayName": user.get("displayName", upn),
            "userPrincipalName": upn,
            "riskLevel": worst["riskLevelAggregated"],
            "riskState": risk_state,
            "riskDetail": worst["riskDetail"],
            "riskLastUpdatedDateTime": worst["createdDateTime"],
            "isDeleted": False,
            "isProcessing": False,
        }

    def _report_from_detections(
        self, upn: str, detections: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Worst detection's risk level/state, in the riskyUser shape."""
        rank = {"none": 0, "low": 1, "medium": 2, "high": 3}
        worst = max(detections, key=lambda d: rank.get(d["riskLevel"], 0))
        states = [d["riskState"] for d in detections]
        if "atRisk" in states:
            risk_state = "atRisk"
        elif "remediated" in states:
            risk_state = "remediated"
        else:
            risk_state = "none"
        user = self._users_by_upn.get(upn, {})
        return {
            "id": user.get("id", ""),
            "userDisplayName": user.get("displayName", upn),
            "userPrincipalName": upn,
            "riskLevel": worst["riskLevel"],
            "riskState": risk_state,
            "riskDetail": worst["riskDetail"],
            "riskLastUpdatedDateTime": worst["lastUpdatedDateTime"],
            "isDeleted": False,
            "isProcessing": False,
        }


def _load_from_dir(directory: Path, *, required: bool) -> FixtureStore:
    paths = {name: directory / f"{name}.jsonl" for name in FIXTURE_NAMES}
    missing = [str(paths[name]) for name in FIXTURE_NAMES if not paths[name].exists()]
    if missing:
        if required:
            raise FixtureNotFoundError(
                f"{FIXTURES_ENV_VAR} is set to {directory}, but required fixture "
                f"file(s) are missing: {', '.join(missing)}"
            )
        dataset = data_generator.generate_dataset()
        return FixtureStore(**{name: dataset[name] for name in FIXTURE_NAMES})
    data = {name: _load_jsonl(path) for name, path in paths.items()}
    optional = directory / f"{OPTIONAL_FIXTURE_NAME}.jsonl"
    data[OPTIONAL_FIXTURE_NAME] = _load_jsonl(optional) if optional.exists() else []
    return FixtureStore(**data)


def load_fixtures(directory: str | Path | None = None) -> FixtureStore:
    """Load fixtures, honouring ``ITDR_FIXTURES_DIR``.

    With no argument the environment decides: when ``ITDR_FIXTURES_DIR`` is set
    the four required files must be in that folder (no fallback to the
    generated synthetic set); when it is unset the committed synthetic
    fixtures load, or regenerate if absent. An explicit ``directory`` keeps the
    old behaviour (regenerate if incomplete).
    """
    if directory is None:
        env_dir = os.environ.get(FIXTURES_ENV_VAR)
        if env_dir:
            return _load_from_dir(Path(env_dir), required=True)
        return _load_from_dir(DEFAULT_FIXTURES_DIR, required=False)
    return _load_from_dir(Path(directory), required=False)


_STORE: FixtureStore | None = None


def get_store() -> FixtureStore:
    """Lazily construct and return the process-wide fixture store."""
    global _STORE
    if _STORE is None:
        _STORE = load_fixtures()
    return _STORE
