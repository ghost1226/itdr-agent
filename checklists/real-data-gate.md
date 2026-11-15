# Checklist — real-data-gate

Task: let the anonymization gate accept the public Splunk `attack_data` domain
`splunkresearch.com` only, so the README's offline orchestrator path runs on
the real set, while every other non-synthetic domain is still refused.

- [x] gate: `ALLOWED_EMAIL_DOMAINS` adds `splunkresearch.com` with a one-line reason -> `../itdr_agent/orchestrator.py::"splunkresearch.com"`
- [x] test: `@splunkresearch.com` and `@contoso.com` pass the gate -> `../tests/test_orchestrator.py::test_anonymization_allows_public_splunk_domain`
- [x] test: `@gmail.com`, `@splunkresearch.com.evil.io`, `@notsplunkresearch.com` still raise -> `../tests/test_orchestrator.py::test_anonymization_still_blocks_other_domains`
- [x] README: limitation paragraph replaced by one line (gate allows the domain, refuses every other) -> `../README.md::still refuses every other non-synthetic domain`
- [x] PROGRESS.md: State block + What's Done real-data entries updated, still uncommitted -> `../PROGRESS.md::real-data-gate`
- [x] evidence: offline orchestrator runs on REAL_001, REAL_002, REAL_003 (verdict, confidence, tool calls, refused?) -> `real-data-gate-evidence.txt::REAL_001`
- [x] evidence: GUI `GuiRun` offline non-interactive on REAL_001 -> `real-data-gate-evidence.txt::GuiRun`
- [x] full suite `python -m pytest -q` green -> `real-data-gate-evidence.txt::passed`
- [x] `python scripts/finish_check.py checklists/real-data-gate.md` PASS
- [x] `python scripts/check_progress.py` exit 0
