# Checklist — real-data-splunk

Task: add the optional public Splunk `attack_data` set (`data/fixtures_real/`)
and let the app load it with `ITDR_FIXTURES_DIR`, without touching the synthetic
fixtures or the evaluation numbers.

- [x] importer: deterministic stdlib importer with `import_all` -> `../scripts/import_splunk_azuread.py::def import_all`
- [x] sign_ins.jsonl: 31 properties records, UPN lowercased, sorted by createdDateTime then id -> `../data/fixtures_real/sign_ins.jsonl`
- [x] risk_detections.jsonl: 3 properties records, UPN lowercased -> `../data/fixtures_real/risk_detections.jsonl`
- [x] alerts.jsonl: one alert per detection, REAL_001..REAL_003, fixture shape -> `../data/fixtures_real/alerts.jsonl::REAL_001`
- [x] users.jsonl: one bare profile per distinct UPN, invented fields set to unknown -> `../data/fixtures_real/users.jsonl::unknown`
- [x] directory_audits.jsonl: empty file written by the importer -> `../scripts/import_splunk_azuread.py::directory_audits.jsonl`
- [x] ground_truth.jsonl: 3 rows, scenario real_public_thin_data -> `../data/fixtures_real/ground_truth.jsonl::real_public_thin_data`
- [x] NOTICE.md: source repo, files, technique, Apache-2.0, Copyright Splunk Inc., what changed -> `../data/fixtures_real/NOTICE.md::Copyright Splunk Inc.`
- [x] fixture_store: ITDR_FIXTURES_DIR required load, no silent fallback -> `../itdr_agent/fixture_store.py::ITDR_FIXTURES_DIR`
- [x] fixture_store: optional risk_detections and detection-based risky_user_report -> `../itdr_agent/fixture_store.py::risk_detections`
- [x] fixture_store: _parse handles 7-digit fractions and one-digit hours -> `../itdr_agent/fixture_store.py::_FRACTION`
- [x] tests/test_real_data.py: counts, lowercase, no invention, idempotence, NOTICE, env default/set/missing, risk report, synthetic untouched, timestamps -> `../tests/test_real_data.py::test_import_is_idempotent`
- [x] windows-compat write registry includes the importer -> `../tests/test_windows_compat.py::import_splunk_azuread.py`
- [x] README: Optional public real data (Splunk attack_data) section -> `../README.md::Splunk attack_data`
- [x] PROGRESS.md: State block and What's Done, uncommitted awaiting Joe -> `../PROGRESS.md::real-data-splunk`
- [x] offline REAL_001 run captured: verdict and tool calls
