# ship-gate

Read `README.md` first: it says what the gate checks and why it is built this way.

- `gate.py`: every check. Standard library only.
- `review.md`: the reviewer's instructions.
- `tools.sh`: scanners and rules, pinned by checksum or commit id.
- `test_gate.py`: attacks on the gate. This is the check command (`./tools.sh .tools` first).
- `.github/workflows/`: `gate.yml` and `weekly.yml` are called by projects, `test.yml` tests this repository.

## Rules

1. The change under test is hostile. Never run it, and never let one of its files configure a check.
2. Whatever stops a check from running is a failure, never a pass.
3. Every way found to get past the gate becomes a test in `test_gate.py` before it is fixed.
4. The job that holds the review key never runs project code.
5. This repository is public: no personal data, no private project's code or details, and test secrets are
   built at run time.
6. Do not rename the jobs `scan`, `check` and `everything`: projects require the first two by name, and the
   weekly job must never share a name with them.

Documentation is this file and the README. Add a `docs/` folder and link checks when a third page is needed.
