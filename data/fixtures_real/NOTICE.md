# NOTICE — public Splunk attack_data fixtures

`data/fixtures_real/` is generated from two public, anonymized log files
from [Splunk `attack_data`](https://github.com/splunk/attack_data),
technique T1110.003 (Brute Force: Password Spraying):

- `data/sources/splunk_attack_data/password_spraying_azuread-azuread_signin.log`
- `data/sources/splunk_attack_data/azuread_highrisk-azure-audit.log`

Licensed under the Apache License, Version 2.0 (Apache-2.0).
Copyright Splunk Inc.

These are public anonymized test logs, not a real tenant and not work data.

## What the importer changed

- Every `userPrincipalName` is lowercased (the risk-detection file used
  `Ava.Brown@...` where the sign-in file used lowercase).
- `alerts.jsonl`, `users.jsonl` and `ground_truth.jsonl` are derived by
  `scripts/import_splunk_azuread.py`; the source logs have no alert or
  label records.
- A profile `id` is the source `userId`; when a UPN appears in both files
  the risk-detection `userId` is kept.
- No other field is altered.

Regenerate with `python scripts/import_splunk_azuread.py`.

This optional set is **not used in the evaluation numbers** (`eval/`); the
synthetic set in `data/fixtures/` stays the default and the only source of
the scores. See the README.

