# Checklist — real-data-window-burst

Brief: `~/itdr-real-data/briefs/pi-brief-2026-11-30-window-and-burst.md`, Task A
(anchor the 168-hour window at the alert) and Task B (BURST place shows travel).
Red first, then green. No commits, no network. Paths relative to `checklists/`.

- [x] fixture_store: thread-local window anchor; both lookups use the anchor's cutoff -> `../itdr_agent/fixture_store.py::def _window_start`
- [x] fixture_store: `window_anchored_at` context manager saves and restores the anchor -> `../itdr_agent/fixture_store.py::def window_anchored_at`
- [x] orchestrator: sets the anchor from the alert and restores it in the run's finally -> `../itdr_agent/orchestrator.py::set_window_anchor`
- [x] summary: `_place_of` returns one place as today, a chain in time order when several -> `../itdr_agent/summary.py::def _place_of`
- [x] summary: each burst row carries its place -> `../itdr_agent/summary.py::"place": _place(e)`
- [x] app.py: the burst row shows app · device · place -> `../app.py::r["place"]`
- [x] test: the anchored window reads REAL_004's 15 sign-ins, the store clock reads 0 -> `../tests/test_real_data.py::def test_window_anchor_reads_from_the_alert`
- [x] test: the anchor is scoped to the context -> `../tests/test_real_data.py::def test_window_anchor_is_scoped`
- [x] test: the orchestrator on REAL_004 sees its own sign-ins -> `../tests/test_real_data.py::def test_orchestrator_anchors_real_004`
- [x] test: ALERT_001's BURST place names both cities in order -> `../tests/test_evidence_tree.py::def test_impossible_travel_burst_place_names_both_cities`
- [x] test: a one-place burst is unchanged -> `../tests/test_evidence_tree.py::def test_one_place_burst_is_unchanged`
- [x] test: burst rows carry their place -> `../tests/test_evidence_tree.py::def test_burst_rows_carry_their_place`
- [x] evidence: 10-alert synthetic before/after table identical -> `real-data-window-burst-evidence.txt::10-alert table`
- [x] evidence: REAL_001-004 before/after -> `real-data-window-burst-evidence.txt::REAL_004`
- [x] PROGRESS.md records the task and the mechanism -> `../PROGRESS.md::window-and-burst`
- [x] full suite green -> `real-data-window-burst-evidence.txt::passed`
- [x] `python scripts/finish_check.py checklists/real-data-window-burst.md` PASS
- [x] `python scripts/check_progress.py` exit 0
