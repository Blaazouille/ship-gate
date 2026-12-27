# ship-gate

One safety gate for all of Jason's projects. AI agents write the code and nobody reviews it by hand, so a
change reaches `main` only if this gate finds nothing dangerous in it. It works the same whichever model
or tool wrote the change.

Status: the gate protects two private projects, and one of them uses the shared merge below.

## What it checks

On a pull request, only what the change adds can block. Once a week, the whole project is judged, history
included.

| Check | Blocks on |
|---|---|
| secrets | a key or password in any commit, even if a later commit removes it; a `.env` or key file |
| dependencies | a version with a known vulnerability |
| code | a pattern known to be unsafe, such as disabled certificate checks; a file too slow or too large to scan |
| hidden text | invisible characters that disguise what a line does; a binary file other than an image, font, PDF, sound or video |
| tests | fewer tests than before, or a disabled test |
| ship-gate version | a workflow that calls this repository at anything but the full id of a commit on its `main` |
| review | a harm that a second model can trace in the code: missing access control, leaked personal data, a broken project rule |
| check | the project's own command fails |

A check that cannot run counts as failed. If a secret is found, the change is not sent to the reviewer.

## Add it to a project

Create `.github/workflows/ship-gate.yml`:

```yaml
name: ship-gate
on:
  pull_request:
    branches: [main]
permissions:
  contents: read
jobs:
  gate:
    uses: Blaazouille/ship-gate/.github/workflows/gate.yml@<commit id>
    with:
      python: "3.12"
      check: |
        pip install -r requirements-dev.txt
        python -m pytest -q
      review-url: https://provider.example/v1
      review-model: model-name
    secrets:
      review-key: ${{ secrets.REVIEW_KEY }}
```

And `.github/workflows/ship-gate-weekly.yml`:

```yaml
name: ship-gate-weekly
on:
  schedule:
    - cron: "41 5 * * 1"
  workflow_dispatch:
permissions:
  contents: read
jobs:
  weekly:
    uses: Blaazouille/ship-gate/.github/workflows/weekly.yml@<commit id>
```

Use the full id of the latest commit here, so that a change to this repository reaches a project only through a
pull request there.

The review key goes in an environment named `review` that only pull request runs can use. In a private
repository this needs GitHub Pro. With `R` set to `owner/project`:

```bash
gh api -X PUT "repos/$R/environments/review" \
  -F "deployment_branch_policy[protected_branches]=false" \
  -F "deployment_branch_policy[custom_branch_policies]=true"
gh api -X POST "repos/$R/environments/review/deployment-branch-policies" -f name='refs/pull/*/merge'
gh secret set REVIEW_KEY -R "$R" --env review
```

Then require the checks `gate / scan` and `gate / check` on `main`, from the GitHub Actions app only.

## Merge without Jason

A change that passed the gate can merge by itself, unless it touches something reserved for Jason. Create
`.github/workflows/ship-gate-merge.yml`:

```yaml
name: ship-gate-merge
on:
  workflow_run:
    workflows: [ship-gate] # the name of the workflow above
    types: [completed]
permissions: {}
jobs:
  merge:
    permissions:
      checks: write
      contents: write
      pull-requests: write
    uses: Blaazouille/ship-gate/.github/workflows/merge.yml@<commit id>
    with:
      reserved: |
        src/auth/ # sign-in
        src/schema.sql # the format of saved data
      safety-tests: |
        test/access.test.ts
```

Once this file is on `main`, also require the check `may merge without Jason`, from the GitHub Actions app only. It
stays in progress, with the reasons, while a change waits for Jason: GitHub blocks the merge without showing a
failure. It turns green a few seconds before an automatic merge, and red only when something went wrong. A command
that waits for every check to finish, such as `gh pr checks --watch`, needs a time limit.

Reserved in every project:

- workflows, hidden files and folders, and instructions that agents follow (`AGENTS.md`, `CLAUDE.md`, skills);
- every file at the root, except `README.md` and `CONTRIBUTING.md`;
- a new package or a new major version. Smaller npm updates can merge; other package managers wait for Jason;
- a test file removed or moved;
- a breaking change (`feat!:`), the label `hold`, a fork, or 100 files or more.

A project can add to this list and cannot take anything away:

| Input | One per line |
|---|---|
| `reserved` | a file, or a folder ending with `/`. Text after ` # ` is the reason shown on the pull request |
| `safety-tests` | a test that may gain lines but not lose any, in the same form |
| `required-checks` | another check that must pass, by name |

A listed path that is not on `main` turns every pull request red, because it would protect nothing.

The reviewer can be any provider that speaks the OpenAI chat completions format. Pick one that does not
train on what it receives, and give the key a spending limit. To change model, edit the two `review-` lines.

## Accept a finding

Each finding has an id, such as `deps:requests:PYSEC-2023-74`. Add it to `allow:` in the project's workflow
file. Agents' accounts must not have GitHub's `workflow` permission, so only Jason can do this. The id of a
secret ends with a hash of its value: accepting one leaves any other in the same file blocked.

## Why an agent cannot talk its way past it

- Settings live in the project's workflow file, which agents cannot edit. GitHub variables would not do:
  anyone who can push can change them, and could point the review at a server that always approves.
- The change is read from a bare copy of the repository. Its own ignore files, scanner settings, Git
  attributes and "ignore this line" comments have no effect.
- The review key is out of reach of a workflow started by pushing a branch: its environment accepts pull
  request runs only.
- The job that holds the review key never runs the project's code. The job that runs the code holds no key.
- The reviewer reads the project's rules as they were before the change.
- The merge job holds a token that can write, so it never downloads the project. It reads the change through GitHub's
  API and runs the script of the pinned commit, with the reserved list that is on `main`.
- GitHub also accepts the id of a commit that exists only in a fork of this repository. The gate refuses it.
- The gate refuses to run for anything but a pull request to the default branch, because a pass obtained
  elsewhere would count for the same commit.

## Limits

- The reviewer is a model. It can miss a flaw or block a sound change.
- It sees the change and the functions around it, not the whole project.
- Not covered yet, planned with the first online app: calling every route without a login and as another
  user, measured response times and bundle size, and a probe after deployment.
- A merge made by the workflow starts no other workflow: GitHub ignores events caused by its own token. A project
  that deploys on each push to `main` needs another way to start.
- GitHub gives no review key to a pull request from a fork, so it is blocked. Dependabot reads its own list of
  secrets, which only its own runs can read: add `REVIEW_KEY` there too.

## Run it here

Linux only (WSL works), with Python 3.12 or later and Git.

```bash
./tools.sh .tools
python3 test_gate.py
node --test test_auto_merge.ts # Node 24
REVIEW_CMD="any command that reads a prompt and prints the answer" \
  python3 gate.py --repo ../some-project --base main
```
