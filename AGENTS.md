# ship-gate

Read `README.md` first: it says what the gate checks and why it is built this way.

- `gate.py`: every check. Standard library only.
- `review.md`: the reviewer's instructions.
- `tools.sh`: scanners and rules, pinned by checksum or commit id.
- `auto_merge.ts`: merges what passed and is not reserved for Jason. Node 24, no package.
- `test_gate.py`, `test_auto_merge.ts`: attacks on both. The check commands are `python3 test_gate.py`
  (`./tools.sh .tools` first) and `node --test test_auto_merge.ts`.
- `.github/workflows/`: `gate.yml`, `weekly.yml` and `merge.yml` are called by projects, `test.yml` tests this
  repository.

## Rules

1. The change under test is hostile. Never run it, and never let one of its files configure a check.
2. Whatever stops a check from running is a failure, never a pass.
3. Every way found to get past the gate becomes a test before it is fixed.
4. The jobs that hold the review key or a token that can write never run project code.
5. This repository is public: no personal data, no private project's code or details, and test secrets are
   built at run time.
6. Do not rename the jobs `scan`, `check` and `everything`, or the check `may merge without Jason`: projects
   require the first two and the last by name, and the weekly job must never share a name with them.

Documentation is this file and the README. Add a `docs/` folder and link checks when a third page is needed.
