# Checklist — PQC identity-crypto candidate (2026-12-08)

Task: add one candidate (P1) to the repo's candidate list: flag attacker-added
app / service-principal certificate credentials (MITRE T1098.001) and report
each certificate's key type against the post-quantum deadlines (NIST IR 8547).
Joe asked for it on 2026-12-08 ("yes"). Docs + tests only; no agent code. The
list stays candidates, not commitments: read-only, synthetic data.

- [x] the PQC section heading carries its date -> `../docs/competitor-ideas.md::Post-quantum candidates (2026-12-08)`
- [x] one P1 candidate -> `../docs/competitor-ideas.md::P1 — Quantum-vulnerable credentials added to apps`
- [x] P1 cites MITRE T1098.001 and NIST IR 8547 -> `../docs/competitor-ideas.md::T1098.001` `../docs/competitor-ideas.md::IR 8547`
- [x] P1 names its Graph fields for the graph-field-check skill -> `../docs/competitor-ideas.md::keyCredentials`
- [x] P1 has files, why, data and size lines -> `../docs/competitor-ideas.md::Data it needs`
- [x] the header names the new source -> `../docs/competitor-ideas.md::post-quantum`
- [x] a test pins P1 -> `../tests/test_pqc_idea.py::def test_p1_cites_its_sources`
- [x] PROGRESS.md records the red and green commits -> `../PROGRESS.md::pqc-identity-idea: red`
- [x] full suite green and check_progress exits 0
