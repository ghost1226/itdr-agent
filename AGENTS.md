# Project Rules — ITDR Identity Incident Builder

These rules stand for the life of the project. Read this and PROGRESS.md at the start of every session.

---

## Standing Rules

1. **Synthetic data, or public open-licensed datasets with the license credited** (e.g. Splunk `attack_data`, Apache-2.0). Never work data, never personal data, never a real tenant without Joe's explicit OK. Never ask for real logs, alerts or users from work.
2. **Virtual environment inside the project folder.** Nothing installed globally.
3. **API keys only in `.env`.** `.env` is gitignored. Never hardcode a key.
4. **Red-green TDD.** Write the failing test first, then make it pass.
5. **Commit after every task** inside this repo, `~/itdr-agent` (private GitHub remote `ghost1226/itdr-agent`). Do **not** run `git init`. The old copy at `~/ai-agents-class/itdr-agent` is frozen; never work there.
6. **Ask before running any command outside the project folder.**
7. **Ask me only about scope, design, or missing facts.** Decide implementation details yourself.
8. **At the end of every task, update PROGRESS.md** (done, next, decisions, problems, commit hash) and commit it.
9. **After each checkpoint, stop, show the evidence, and wait for Joe's go before starting the next one.**
10. **When something is fixed or decided, delete the old text from PROGRESS.md instead of striking it, and keep the State block at the top current. Run `python scripts/check_progress.py` before calling a task done.**

## Session Start Ritual

At the start of every session:
1. Read `PLAN.md`.
2. Read `PROGRESS.md`.
3. Then do what PROGRESS.md says is next.
