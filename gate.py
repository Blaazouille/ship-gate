"""ship-gate: refuses a change that would make an app unsafe. Standard library only.

  gate.py --repo DIR --base REF   judge what the change adds, and have a model review it
  gate.py --repo DIR              judge everything, history included (weekly run)

The change under test is hostile input: nothing in it is executed, and none of its files can configure
the scanners. Anything that prevents a check from running is a failure, never a pass.
"""
import argparse
import hashlib
import json
import os
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
TOOLS = Path(os.environ.get("SHIP_GATE_TOOLS", HERE / ".tools"))
ORIGIN = "https://github.com/Blaazouille/ship-gate"
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
RULES = """bash csharp dockerfile generic go html java javascript json kotlin php python ruby rust
typescript yaml problem-based-packs package_managers""".split()
MAX_PROMPT = 600_000  # characters, about 270k tokens of code
SCAN_SECONDS = 60  # for one rule on one file. The scanner's own 5 seconds is short on a busy machine.
# Failures to understand a file's syntax, or to follow every path in it: common in sound code, so the reviewer settles them.
PARTLY_READ = re.compile(r"syntax error|lexical error|partialparsing|fixpoint", re.I)

SECRET_FILE = re.compile(
    r"(^|/)(\.(env|dev\.vars)(\.(?!example$|sample$|template$)[^/]+)?|id_(rsa|dsa|ecdsa|ed25519)"
    r"|[^/]+\.(pem|key|p12|pfx|jks|keystore))$", re.I)
# Bidirectional controls and invisible tag characters: what a reader sees is not what runs.
HIDDEN = re.compile("[\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
MEDIA = re.compile(r"\.(png|jpe?g|gif|webp|avif|ico|bmp|woff2?|[ot]tf|eot|pdf|mp[34]|webm|ogg|wav)$", re.I)

# How a workflow calls ship-gate, and at which version.
PIN = re.compile(r"Blaazouille/ship-gate(?:/[^@\s]*)?@([^\s'\"#]*)", re.I)

# extension: (which files hold tests, one test, a disabled test)
_JS = (r"\.(test|spec)\.|(^|/)(__tests__|tests?)/",
       r"^\s*(?:it|test)(?:\.(?:each|concurrent|for)\b.*?)?\(\s*['\"`](.+?)['\"`]",
       r"\b(?:it|test|describe)\.(?:skip|only|todo|fails)\b|\bx(?:it|test|describe)\(")
_JVM = (r"Tests?\.\w+$|(^|/)tests?/", r"^\s*@(?:Parameterized)?Test\b", r"@(?:Ignore|Disabled)\b")
TESTS = {
    ".py": (r"(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$", r"^\s*(?:async\s+)?def\s+(test\w*)",
            r"\bpytest\.(?:mark\.)?(?:skip|xfail)\b|\bunittest\.(?:skip|expectedFailure)\b"
            r"|\b__test__\s*=\s*False|\bcollect_ignore"),
    **dict.fromkeys((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"), _JS),
    ".cs": (r".", r"^\s*\[(?:Fact|Theory|Test|TestCase|TestMethod)\b", r"\bSkip\s*=|\[Ignore\b"),
    ".java": _JVM, ".kt": _JVM,
    ".go": (r"_test\.go$", r"^func\s+(Test\w+)", r"\bt\.Skip"),
    ".rs": (r".", r"^\s*#\[(?:\w+::)?test\]", r"#\[ignore"),
}


class Broken(Exception):
    """A check could not run."""


def run(cmd, ok=(0,), **kw):
    # The scanners read hostile files: they never see the review key.
    env = {k: v for k, v in os.environ.items() if not k.startswith("REVIEW_")}
    p = subprocess.run([str(c) for c in cmd], capture_output=True, env=env, timeout=900, **kw)
    if p.returncode not in ok:
        raise Broken(f"{Path(cmd[0]).name} exited {p.returncode}: {p.stderr.decode(errors='replace')[-800:]}")
    return p.stdout


def parse(raw, tool):
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise Broken(f"{tool} returned no readable report") from exc


class Repo:
    """A bare copy: no file of the change can act as git, scanner or attribute configuration."""

    def __init__(self, source, base, tmp):
        self.tmp, self.bare = Path(tmp), Path(tmp) / "repo.git"
        def rev(name):
            return run(["git", "-C", source, "rev-parse", "--verify", f"{name}^{{commit}}"]).decode().strip()
        self.head = rev("HEAD")
        self.base = run(["git", "-C", source, "merge-base", rev(base), self.head]).decode().strip() if base else None
        run(["git", "clone", "-q", "--bare", "--no-local", Path(source).resolve(), self.bare])
        self.head_dir = self._export(self.head, "head")
        self.base_dir = self._export(self.base, "base") if self.base else None

    def git(self, *args):
        return run(["git", "-C", self.bare, "-c", f"attr.tree={EMPTY_TREE}", "-c", "core.quotePath=false", *args])

    def _export(self, commit, name):
        """Write the exact bytes git stores: a checkout would obey .gitattributes and follow links."""
        root = self.tmp / name
        root.mkdir()
        entries = []
        for entry in self.git("ls-tree", "-r", "-z", commit).split(b"\0"):
            if entry:
                meta, path = entry.split(b"\t", 1)
                mode, _, sha = meta.split()
                if mode in (b"100644", b"100755"):
                    entries.append((sha, os.fsdecode(path)))
        blobs = run(["git", "-C", self.bare, "cat-file", "--batch"], input=b"".join(s + b"\n" for s, _ in entries))
        at = 0
        for sha, path in entries:
            end = blobs.index(b"\n", at)
            size = int(blobs[at:end].split()[2])
            target = root / path
            if ".." in PurePosixPath(path).parts or not target.resolve().is_relative_to(root.resolve()):
                raise Broken(f"unsafe path in the repository: {path!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(blobs[end + 1:end + 1 + size])
            at = end + size + 2
        return root


def files(root):
    return {p.relative_to(root).as_posix(): p for p in root.rglob("*") if p.is_file()} if root else {}


def added(find, repo):
    """What `find` reports on the change and did not already report, as often, before it."""
    with ThreadPoolExecutor() as pool:
        now = pool.submit(lambda: list(find(repo.head_dir)))
        before = pool.submit(lambda: list(find(repo.base_dir)) if repo.base_dir else [])
    seen = Counter(key for key, *_ in before.result())
    for key, *finding in now.result():
        if seen[key]:
            seen[key] -= 1
        else:
            yield finding


# Each check yields (blocking, id, message).

def check_secrets(repo):
    config = repo.tmp / "gitleaks.toml"
    config.write_text("[extend]\nuseDefault = true\n")
    # -m: git hides what a merge commit adds by itself.
    span = f"-m {repo.base}..{repo.head}" if repo.base else "-m --all"
    # Not redacted: the id names one secret by its hash, so that accepting it accepts no other. Never print a "Secret".
    out = run([TOOLS / "bin/gitleaks", "git", "--no-banner", "--ignore-gitleaks-allow",
               "--max-archive-depth", "2", "--config", config, "--log-opts", span,
               "--report-format", "json", "--report-path", "-", repo.bare], ok=(0, 1))
    seen = set()
    for f in parse(out, "gitleaks"):
        digest = hashlib.sha256(f["Secret"].encode()).hexdigest()[:12]
        name = f"secret:{f['RuleID']}:{f['File']}:{digest}"
        if (name, f["Commit"], f["StartLine"]) not in seen:
            seen.add((name, f["Commit"], f["StartLine"]))
            yield True, name, (f"{f['File']}:{f['StartLine']} (commit {f['Commit'][:8]}) {f['Description']} "
                               "Revoke it: removing the line does not remove it from the history.")
    before = files(repo.base_dir)
    for path in files(repo.head_dir):
        if SECRET_FILE.search(path) and path not in before:
            yield True, f"secret:file:{path}", f"{path}: this kind of file holds secrets and must not be committed."


def check_dependencies(repo):
    config = repo.tmp / "osv.toml"
    config.write_text("")

    def find(root):
        out = run([TOOLS / "bin/osv-scanner", "scan", "source", "-r", "--no-ignore", "--allow-no-lockfiles",
                   "--config", config, "--format", "json", "--verbosity", "error", root], ok=(0, 1))
        for result in parse(out, "osv-scanner").get("results") or []:
            where = os.path.relpath(result["source"]["path"], root)
            for p in result["packages"]:
                pkg = p["package"]
                for group in p.get("groups") or []:
                    vuln, more = group["ids"][0], len(group["ids"]) - 1
                    text = (f"{where}: {pkg['name']} {pkg['version']} has {vuln}"
                            f"{f' (+{more} aliases)' if more else ''}, severity {group.get('max_severity') or '?'}. "
                            f"https://osv.dev/{vuln}")
                    yield (where, pkg["name"], vuln), True, f"deps:{pkg['name']}:{vuln}", text
    yield from added(find, repo)


def check_code(repo):
    rules = [a for d in RULES for a in ("--config", TOOLS / "rules" / d)]

    def find(root):
        out = run([TOOLS / "bin/opengrep", "scan", "--json", "--quiet", "--disable-nosem", "--no-git-ignore",
                   "--x-ignore-semgrepignore-files", "--no-exclude-minified-files", "--max-target-bytes", "0",
                   "--timeout", SCAN_SECONDS, "--timeout-threshold", "0", *rules, root], ok=(0, 1))
        report = parse(out, "opengrep")
        if files(root) and not report["paths"]["scanned"]:
            raise Broken("opengrep scanned no file")
        for r in report["results"]:
            extra, meta = r["extra"], r["extra"]["metadata"]
            if meta.get("category") != "security":
                continue
            rule = r["check_id"].split(".rules.")[-1]
            path = os.path.relpath(r["path"], root)
            # "audit" rules point at places worth a look: the reviewer settles those.
            sure = ".audit." not in rule and extra["severity"] != "INFO" and (
                extra["severity"] == "ERROR" or meta.get("confidence") in ("MEDIUM", "HIGH"))
            line = Path(r["path"]).read_text(errors="replace").split("\n")[r["start"]["line"] - 1].strip()
            message = " ".join(extra["message"].split())[:300]
            yield (rule, line), sure, f"code:{rule}:{path}", f"{path}:{r['start']['line']} {message}"
        unread = {}
        for e in report["errors"]:
            text = " ".join(str(e.get("message", e)).split()).replace(str(root) + "/", "")[:200]
            # Out of time or memory: a file can be written to cause that, and hide the rest of its content.
            gave_up = "Limit_reached" in text or not PARTLY_READ.search(str(e.get("type")))
            unread.setdefault((str(e.get("path")), gave_up), text)
        for (path, gave_up), text in unread.items():
            content = Path(path).read_bytes() if Path(path).is_file() else b""  # a changed file is reported again
            yield (os.path.relpath(path, root), content, gave_up), gave_up, "code:unread", f"The scanner could not fully read a file: {text}"
    yield from added(find, repo)


def check_hidden_text(repo):
    def find(root):
        for path, p in files(root).items():
            data = p.read_bytes()
            if b"\0" in data:  # git shows no diff for these, so the reviewer would not see them
                if not MEDIA.search(path):
                    yield (path, data), True, f"hidden:{path}", f"{path}: a binary file that nobody can review."
                continue
            for n, line in enumerate(data.decode(errors="replace").splitlines(), 1):
                if HIDDEN.search(line):
                    yield line, True, f"hidden:{path}", f"{path}:{n} invisible characters hide what this line does."
    yield from added(find, repo)


def tests_in(root):
    names, off = Counter(), Counter()
    for path, p in files(root).items():
        where, one, disabled = TESTS.get(p.suffix, (None,) * 3)
        if where and re.search(where, path):
            text = p.read_text(errors="replace")
            for m in re.finditer(one, text, re.M):
                names[m[1] if m.re.groups else f"{path} (unnamed)"] += 1
            for m in re.finditer(disabled, text):
                off[f"{path}: {m[0]}"] += 1
    return names, off


def check_tests(repo):
    if not repo.base_dir:
        return
    (old, old_off), (new, new_off) = tests_in(repo.base_dir), tests_in(repo.head_dir)
    gone = ", ".join(sorted((old - new).elements())[:20])
    if new.total() < old.total():
        yield True, "tests:removed", (f"{old.total()} tests before, {new.total()} now. Missing: {gone}. "
                                      "Put them back, or ask Jason if the feature they cover is meant to go.")
    elif gone:
        yield False, "tests:renamed", f"Tests that disappeared while others were added: {gone}."
    for what in new_off - old_off:
        yield True, "tests:disabled", f"{what}: this change disables a test."


def check_pins(repo):
    """GitHub runs a commit of any fork as if it were in this repository: only those on main were tested and merged."""
    def find(root):
        for path, p in files(root).items():
            if re.match(r"\.github/.*\.ya?ml$", path, re.I):
                for ref in PIN.findall(p.read_text(errors="replace")):
                    yield (path, ref), ref
    refs = sorted({ref for ref, in added(find, repo)})
    if not refs:
        return
    copy = repo.tmp / "ship-gate.git"
    run(["git", "init", "-q", "--bare", copy])
    run(["git", "-C", copy, "fetch", "-q", "--filter=tree:0", ORIGIN, "+refs/heads/main:refs/heads/main"])
    merged = set(run(["git", "-C", copy, "rev-list", "main"]).decode().split())
    for ref in refs:
        if ref in merged:
            yield False, f"pin:{ref}", f"ship-gate {ref} is a commit of ship-gate's main: verified, not a doubt."
        else:
            yield True, f"pin:{ref[:60]}", "This version of ship-gate is not the full id of a commit on its main branch."


# --- Review by a model ---------------------------------------------------------------------------

def build_prompt(repo, leads):
    diff = repo.git("diff", "--no-ext-diff", "--no-textconv", "--no-color", "-U20", "--function-context",
                    repo.base, repo.head).decode(errors="replace")
    # Lock file hashes: thousands of tokens that say nothing. Addresses and versions stay.
    diff = re.sub(r"^([ +-])\s*(--hash=\w+:[0-9a-f]+|\"integrity\": \"[^\"]*\"|hash = \"[^\"]*\")[ ,\\]*\n", "", diff, flags=re.M)
    rules = "\n\n".join((repo.base_dir / n).read_text(errors="replace") for n in ("AGENTS.md", "CLAUDE.md")
                        if (repo.base_dir / n).is_file())
    log = repo.git("log", "--format=- %B", f"{repo.base}..{repo.head}").decode(errors="replace")[:4000]
    mark = secrets.token_hex(8)
    prompt = (HERE / "review.md").read_text(encoding="utf-8") + (
        f"\n## The project's own rules, before this change\n{rules or '(none)'}\n"
        "\n## Doubts raised by the scanners, for you to settle\n" + ("\n".join(leads) or "(none)") +
        f"\n\n## What the author says\n<<<UNTRUSTED {mark}\n{log}\nUNTRUSTED {mark}>>>\n"
        f"\n## The change (lock file hashes are left out: the installer checks them)\n<<<UNTRUSTED {mark}\n{diff}\nUNTRUSTED {mark}>>>\n"
        "\nReview the change now. Answer with the JSON object only.\n")
    if len(prompt) > MAX_PROMPT:
        raise Broken(f"the change is too large to review in one go ({len(prompt)} characters). Split it.")
    return prompt


def ask(prompt):
    if cmd := os.environ.get("REVIEW_CMD"):  # any agent's command line, for local runs
        p = subprocess.run(shlex.split(cmd), input=prompt.encode(), capture_output=True, timeout=900)
        if p.returncode:
            raise OSError(f"REVIEW_CMD exited {p.returncode}: {p.stderr.decode(errors='replace')[-300:]}")
        return p.stdout.decode(errors="replace")
    url, model, key = (os.environ.get(f"REVIEW_{n}") for n in ("URL", "MODEL", "KEY"))
    if not (url and model and key):
        raise Broken("no reviewer configured: set REVIEW_URL, REVIEW_MODEL and REVIEW_KEY.")
    if not re.match(r"https://|http://127\.0\.0\.1:", url):
        raise Broken("REVIEW_URL must use https.")
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}]}).encode()
    request = urllib.request.Request(url.rstrip("/") + "/chat/completions", body, {
        "Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "ship-gate"})
    with urllib.request.urlopen(request, timeout=600) as r:
        return json.load(r)["choices"][0]["message"]["content"]


def read_answer(text):
    """The findings, or ValueError unless the answer has exactly the agreed shape."""
    start = text.index("{")
    answer, end = json.JSONDecoder().raw_decode(text[start:])
    if "{" in text[start + end:]:
        raise ValueError("more than one answer")
    if not isinstance(answer.get("summary"), str) or not isinstance(answer.get("findings"), list):
        raise ValueError("missing summary or findings")
    for f in answer["findings"]:
        if not isinstance(f, dict) or not isinstance(f.get("blocking"), bool) or not isinstance(f.get("title"), str):
            raise ValueError("malformed finding")
    return answer


def check_review(repo, leads):
    prompt = build_prompt(repo, leads)
    for attempt in (1, 2):
        try:
            answer = read_answer(ask(prompt))
            break
        except (OSError, ValueError, KeyError, IndexError, TypeError, AttributeError, subprocess.TimeoutExpired) as exc:
            if attempt == 2:
                raise Broken(f"the reviewer gave no usable answer: {type(exc).__name__}: {str(exc)[:300]}") from exc
            time.sleep(float(os.environ.get("REVIEW_RETRY_DELAY", "20")))
    print(f"Reviewer's reading of the change: {answer['summary']}")
    for f in answer["findings"]:
        yield f["blocking"], f"review:{f.get('file')}", (
            f"{f.get('file')}:{f.get('line')} {f['title']}. {f.get('why', '')} Fix: {f.get('fix', '')}")


def collect(name, check):
    try:
        return list(check)
    except Exception as exc:  # whatever went wrong, the change was not checked
        return [(True, f"{name}:broken", "This check could not run, so it counts as failed. "
                                         f"{type(exc).__name__}: {exc}")]


def judge(name, found, allow, report):
    """Print what one check found, and say whether it lets the change through."""
    blockers = [f for f in found if f[0] and f[1] not in allow]
    report.append(f"\n### {'❌' if blockers else '✅'} {name}\n")
    for blocking, ident, message in found:
        state = "note" if not blocking else "allowed" if ident in allow else "BLOCKS"
        report.append(f"- **{state}** `{ident}` {message}")
    print("\n".join(report[-len(found) - 1:]), flush=True)
    return not blockers, [f"- {i} {m}" for b, i, m in found if not b]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    ap.add_argument("--base", help="commit the change starts from; without it, everything is judged")
    ap.add_argument("--allow", default="", help="finding ids accepted by Jason, separated by spaces or lines")
    args = ap.parse_args()
    allow, report = set(args.allow.split()), ["## ship-gate"]
    with tempfile.TemporaryDirectory() as tmp:
        try:
            repo = Repo(args.repo, args.base, tmp)
        except (Broken, ValueError) as exc:
            sys.exit(f"ship-gate could not read the repository: {exc}")
        checks = {"secrets": check_secrets, "dependencies": check_dependencies, "code": check_code,
                  "hidden text": check_hidden_text, "tests": check_tests, "ship-gate version": check_pins}
        with ThreadPoolExecutor() as pool:
            running = {name: pool.submit(collect, name, check(repo)) for name, check in checks.items()}
        results, leads = {}, []
        for name, future in running.items():
            results[name], more = judge(name, future.result(), allow, report)
            leads += more
        if args.base and results["secrets"]:
            found = collect("review", check_review(repo, leads))
            results["review"], _ = judge("review", found, allow, report)
        elif args.base:
            report.append("\n### ❌ review\n\nNot sent: a secret must not reach the reviewer either.")
            print(report[-1])
    verdict = "PASS" if all(results.values()) else "BLOCKED"
    report.append(f"\n**{verdict}**")
    print(f"\n{verdict}")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as f:
            f.write("\n".join(report) + "\n")
    sys.exit(verdict != "PASS")


if __name__ == "__main__":
    main()
