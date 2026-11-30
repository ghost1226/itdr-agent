# Checklist — real-data alerts must not claim a successful sign-in

Brief: ~/itdr-real-data/briefs/pi-brief-2026-11-29.md, Task A. Red first, then green.
No commits this session (the brief overrides AGENTS.md rule 5).

- [x] red: stage tests for a missing or unknown status in tests/test_summary.py -> `../tests/test_summary.py::def test_stage_without_status_is_not_in_the_data`
- [x] red: outcome and sign-in count tests for a missing status in tests/test_summary.py -> `../tests/test_summary.py::def test_outcome_without_status_is_not_success`
- [x] red: real alerts carry no invented status in tests/test_real_data.py -> `../tests/test_real_data.py::def test_real_alerts_carry_no_invented_status`
- [x] red: real alert card text never claims success in tests/test_real_data.py -> `../tests/test_real_data.py::def test_real_alert_card_never_claims_success`
- [x] red: investigator summary does not count a missing status as success in tests/test_investigator_view.py -> `../tests/test_investigator_view.py::def test_summary_does_not_count_a_missing_status_as_success`
- [x] importer: no invented status on REAL alerts -> `../scripts/import_splunk_azuread.py::status is not in the alert`
- [x] summary: unknown status text and no errorCode default 0 -> `../itdr_agent/summary.py::NOT_IN_THE_DATA`
- [x] summary: sign-in counts and outcome keep an unknown bucket -> `../itdr_agent/summary.py::unknown += 1`
- [x] investigator: unknown_sign_ins reported next to failed_sign_ins -> `../itdr_agent/investigator.py::unknown_sign_ins`
- [x] fixtures: regenerated alerts.jsonl has no status field -> `../data/fixtures_real/alerts.jsonl::riskEventTypes_v2": ["maliciousIPAddress"]}`
- [x] shortlist: Task B table written -> `~/itdr-real-data/briefs/splunk-shortlist.md::T1098.005`
- [x] PROGRESS.md records the task and its state -> `../PROGRESS.md::REAL_00x alerts no longer carry a status`
