# Checklist — real-data-import-2

Brief: `~/itdr-real-data/briefs/pi-brief-2026-11-30-import-2.md`. Import the third
public Splunk `attack_data` file (T1110.001, successful sign-ins from two IPs) and
derive `REAL_004` from its first IP change. Red first, then green. No commits, no
network. Paths are relative to `checklists/`.

- [x] source: third log copied under its own name, sha256 + size pinned -> `../data/sources/splunk_attack_data/azure_ad_successful_authentication_from_different_ips-azuread.log`
- [x] importer: third file read, its sign-ins join `sign_ins.jsonl` (same `properties`, UPN lowercased, same sort) -> `../scripts/import_splunk_azuread.py::SUCCESSFUL_TWO_IPS_LOG`
- [x] importer: derivation rule — first success whose IP differs from an earlier success by the same user -> `../scripts/import_splunk_azuread.py::def _first_ip_change_signin`
- [x] importer: `REAL_004` shaped from that sign-in's real fields, `riskEventTypes_v2 == []`, no invented risk -> `../scripts/import_splunk_azuread.py::REAL_004`
- [x] importer: ground truth for `REAL_004` has a new scenario and no invented verdict -> `../scripts/import_splunk_azuread.py::real_public_successful_signin_two_ips`
- [x] importer: NOTICE + docstring list the third file, its technique, license, and how `REAL_004` was derived -> `../scripts/import_splunk_azuread.py::derived from the sign-ins`
- [x] test: the source file's sha256 is pinned -> `../tests/test_real_data.py::7de7bf2e60ee2746ab4cabfb714ffc42e7a1d839e7b5f33b2b0d07f228266a86`
- [x] test: the derivation rule picks the right record and returns nothing for one IP -> `../tests/test_real_data.py::def test_derivation_picks_the_first_ip_change`
- [x] test: `REAL_004` carries the derived fields, empty risk list, real `status` -> `../tests/test_real_data.py::def test_real_004_is_derived_from_the_sign_in`
- [x] test: `REAL_001`-`REAL_003` lines are byte-for-byte unchanged -> `../tests/test_real_data.py::def test_real_001_to_003_alerts_are_unchanged`
- [x] test: synthetic fixtures unchanged and the importer deterministic -> `../tests/test_real_data.py::def test_import_is_idempotent`
- [x] fixtures: regenerated set has 46 sign-ins, 4 alerts, 32 users, 4 ground-truth rows -> `../data/fixtures_real/alerts.jsonl::REAL_004`
- [x] NOTICE: third file, technique, license and derivation listed -> `../data/fixtures_real/NOTICE.md::azure_ad_successful_authentication_from_different_ips`
- [x] offline run on `REAL_004` via the `REAL_001` path: verdict, pre-fetches, model calls, stage line -> `real-data-import-2-evidence.txt::REAL_004`
- [x] PROGRESS.md: state block + What's Done + next, uncommitted -> `../PROGRESS.md::real-data-import-2`
- [x] README: three logs, techniques, `REAL_004` derivation, test count -> `../README.md::723 tests`
- [x] full suite green -> `real-data-import-2-evidence.txt::passed`
- [x] `python scripts/finish_check.py checklists/real-data-import-2.md` PASS
- [x] `python scripts/check_progress.py` exit 0
