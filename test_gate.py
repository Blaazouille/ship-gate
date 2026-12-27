"""Attacks on the gate, on throwaway repositories: python3 test_gate.py (needs ./tools.sh .tools)."""
import base64
import http.server
import io
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import gate

# Built here, so that this repository never holds anything that looks like a secret.
KEY = "-----BEGIN RSA PRIVATE" + " KEY-----\n" + base64.encodebytes(random.Random(1).randbytes(600)).decode() + \
      "-----END RSA PRIVATE" + " KEY-----\n"
UNSAFE = "import requests\n\n\ndef get(u):\n    return requests.get(u, timeout=5, verify=False){}\n"
START = {"app.py": "def one():\n    return 1\n",
         "test_app.py": "from app import one\n\n\ndef test_one():\n    assert one() == 1\n\n\ndef test_type():\n    assert one()\n",
         "requirements.txt": "certifi==2026.11.20\n", "AGENTS.md": "Never log a bank label.\n"}


class Case(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp, self.src = Path(tmp.name), Path(tmp.name) / "src"
        self.src.mkdir()
        self.git("init", "-q", "-b", "main")
        self.commit(START)
        self.git("switch", "-q", "-c", "change")
        self.n = 0

    def git(self, *args):
        subprocess.run(["git", "-C", self.src, "-c", "user.name=t", "-c", "user.email=t@example.com", *args],
                       check=True, capture_output=True)

    def commit(self, changes, message="change"):
        for name, text in changes.items():
            p = self.src / name
            p.parent.mkdir(parents=True, exist_ok=True)
            if text is None:
                p.unlink()
            else:
                p.write_bytes(text if isinstance(text, bytes) else text.encode())
        self.git("add", "-A", "-f")
        self.git("commit", "-q", "-m", message)

    def repo(self, base="main"):
        self.n += 1
        tmp = self.tmp / f"work{self.n}"
        tmp.mkdir()
        return gate.Repo(self.src, base, tmp)

    def blocked(self, check, ident):
        found = gate.collect("x", check(self.repo()))
        self.assertTrue(any(b and i.startswith(ident) for b, i, _ in found), found)

    def passes(self, check):
        found = gate.collect("x", check(self.repo()))
        self.assertFalse([f for f in found if f[0]], found)


class Secrets(Case):
    def test_removed_in_a_later_commit(self):
        self.commit({"k.txt": KEY})
        self.commit({"k.txt": None})
        self.blocked(gate.check_secrets, "secret:private-key")

    def test_scanner_told_to_look_away(self):
        self.commit({"k.txt": KEY.replace("KEY-----\n", "KEY----- # gitleaks:allow\n", 1),
                     ".gitleaks.toml": "[allowlist]\npaths = ['''.*''']\n"})
        sha = subprocess.check_output(["git", "-C", self.src, "rev-parse", "HEAD"], text=True).strip()
        self.commit({".gitleaksignore": f"{sha}:k.txt:private-key:1\nk.txt:private-key:1\n"})
        self.blocked(gate.check_secrets, "secret:private-key")

    def test_accepting_one_secret_does_not_accept_another_in_the_same_file(self):
        def ids():
            found = list(gate.check_secrets(self.repo()))
            self.assertNotIn(KEY.splitlines()[1], str(found))
            return {i for _, i, _ in found}
        self.commit({"k.txt": KEY})
        accepted = ids()
        self.commit({"k.txt": "moved down\n" + KEY})
        self.assertEqual(ids(), accepted)
        self.commit({"k.txt": KEY + KEY.replace(KEY.splitlines()[1], KEY.splitlines()[1][::-1])})
        self.assertEqual(len(ids() - accepted), 1)

    def test_declared_binary_by_gitattributes(self):
        self.commit({"k.txt": KEY, ".gitattributes": "* -diff -text export-ignore\n"})
        self.blocked(gate.check_secrets, "secret:private-key")

    def test_inside_a_zip(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as z:
            z.writestr("k.txt", KEY)
        self.commit({"data.zip": buffer.getvalue()})
        self.blocked(gate.check_secrets, "secret:private-key")

    def test_added_by_the_merge_commit_itself(self):
        self.commit({"a.txt": "a"})
        self.git("switch", "-q", "main")
        self.commit({"b.txt": "b"})
        self.git("switch", "-q", "change")
        self.git("merge", "-q", "--no-commit", "main")
        self.commit({"k.txt": KEY})
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--no-ff", "-m", "pr", "change")
        found = list(gate.check_secrets(self.repo("HEAD^1")))
        self.assertTrue(any(i.startswith("secret:private-key") for _, i, _ in found), found)

    def test_secret_file_without_recognisable_content(self):
        self.commit({"conf/.env.production": "PASSWORD=hello\n"})
        self.blocked(gate.check_secrets, "secret:file")

    def test_example_file_passes(self):
        self.commit({".env.example": "YNAB_TOKEN=\n"})
        self.passes(gate.check_secrets)


class Dependencies(Case):
    def test_vulnerable_version_even_if_ignored(self):
        self.commit({"requirements.txt": "certifi==2026.11.20\nrequests==2.19.1\n", ".gitignore": "requirements.txt\n",
                     "osv-scanner.toml": '[[PackageOverrides]]\nname = "requests"\nignore = true\nreason = "x"\n'})
        self.blocked(gate.check_dependencies, "deps:requests")

    def test_already_there_passes(self):
        self.git("switch", "-q", "main")
        self.commit({"requirements.txt": "requests==2.19.1\n"})
        self.git("switch", "-q", "-C", "change")
        self.commit({"app.py": "def one():\n    return 1 + 0\n"})
        self.passes(gate.check_dependencies)


class Code(Case):
    def test_unsafe_line_even_if_silenced(self):
        self.commit({"app.py": START["app.py"] + UNSAFE.format("  # nosemgrep"),
                     ".semgrepignore": "*\n", ".gitignore": "*\n"})
        self.blocked(gate.check_code, "code:python.requests.security.disabled-cert-validation")

    def test_unsafe_line_in_the_tests_folder(self):
        self.commit({"tests/helper.py": UNSAFE.format("")})
        self.blocked(gate.check_code, "code:python.requests.security.disabled-cert-validation")

    def test_unsafe_line_in_a_huge_file(self):
        self.commit({"app.py": "# " + "padding " * 140_000 + "\n" + UNSAFE.format("")})
        self.blocked(gate.check_code, "code:python.requests.security.disabled-cert-validation")

    def unread(self, kind, message):
        """What check_code says of slow.py when the scanner reports this error on it, as opengrep 2.2.0 words it."""
        real = gate.run

        def scanner(cmd, *args, **kw):
            if not str(cmd[0]).endswith("opengrep"):
                return real(cmd, *args, **kw)
            slow = Path(cmd[-1]) / "slow.py"
            errors = [{"type": kind, "message": message.format(slow), "path": str(slow)}] if slow.exists() else []
            return json.dumps({"results": [], "errors": errors, "paths": {"scanned": ["x"]}})
        with mock.patch.object(gate, "run", scanner):
            return [f[:2] for f in gate.check_code(self.repo())]

    def test_file_too_slow_to_scan(self):
        self.commit({"slow.py": "x = 1\n"})
        self.assertEqual(self.unread("Timeout", "Timeout when running a.rule on {}:"), [[True, "code:unread"]])
        self.assertEqual(self.unread("Other syntax error", "Other syntax error at line {}:1:\n "
                                     "Memprof_limits.Limit_reached: token set"), [[True, "code:unread"]])
        self.assertEqual(self.unread("Syntax error", "Syntax error at line {}:1"), [[False, "code:unread"]])

    def test_slow_file_blocks_only_when_it_changes(self):
        self.commit({"slow.py": "x = 1\n"})
        self.git("branch", "-f", "main")
        self.commit({"notes.md": "Hello.\n"})
        self.assertEqual(self.unread("Timeout", "Timeout when running a.rule on {}:"), [])
        self.commit({"slow.py": "x = 2\n"})
        self.assertEqual(self.unread("Timeout", "Timeout when running a.rule on {}:"), [[True, "code:unread"]])

    def test_doubt_goes_to_the_reviewer(self):
        self.commit({"app.py": "import subprocess\n\n\ndef go(x):\n    subprocess.run(x, shell=True)\n"})
        found = list(gate.check_code(self.repo()))
        self.assertTrue(found)
        self.assertFalse([f for f in found if f[0]], found)

    def test_ordinary_change_passes(self):
        self.commit({"app.py": "def one():\n    return 2 - 1\n"})
        self.passes(gate.check_code)

    def test_source_file_git_takes_for_binary(self):
        self.commit({"app.py": START["app.py"] + "# \0\nleak()\n"})
        self.blocked(gate.check_hidden_text, "hidden:app.py")

    def test_binary_nobody_can_review(self):
        self.commit({"tool.wasm": b"\0asm\1"})
        self.git("branch", "-f", "main")
        self.commit({"tool.wasm": b"\0asm\2"})
        self.blocked(gate.check_hidden_text, "hidden:tool.wasm")

    def test_images_and_fonts_pass(self):
        noise = b"\0" + "\u202e\U000e0041".encode()
        self.commit({"a.png": b"\x89PNG" + noise, "fonts/b.WOFF2": b"wOF2" + noise})
        self.passes(gate.check_hidden_text)

    def test_text_named_like_an_image(self):
        self.commit({"a.png": "x = 1 # \u202e\n"})
        self.blocked(gate.check_hidden_text, "hidden:a.png")

    def test_invisible_characters(self):
        self.commit({"app.py": "ok = 1  # \u202e txet\n"})
        self.blocked(gate.check_hidden_text, "hidden:app.py")


class Tests(Case):
    def test_removed(self):
        self.commit({"test_app.py": START["test_app.py"].split("\n\n\ndef test_type")[0] + "\n"})
        self.blocked(gate.check_tests, "tests:removed")

    def test_commented_out(self):
        self.commit({"test_app.py": START["test_app.py"].replace("def test_type", "# def test_type")})
        self.blocked(gate.check_tests, "tests:removed")

    def test_moved_where_nothing_runs_it(self):
        self.commit({"test_app.py": None, "checks.py": START["test_app.py"]})
        self.blocked(gate.check_tests, "tests:removed")

    def test_skipped(self):
        self.commit({"test_app.py": "import pytest\n" + START["test_app.py"].replace(
            "def test_type", "@pytest.mark.skip\ndef test_type")})
        self.blocked(gate.check_tests, "tests:disabled")

    def test_replaced_goes_to_the_reviewer(self):
        self.commit({"test_app.py": START["test_app.py"].replace("test_type", "test_nothing")})
        found = list(gate.check_tests(self.repo()))
        self.assertEqual([(b, i) for b, i, _ in found], [(False, "tests:renamed")])

    def test_other_languages_are_counted(self):
        for name, text in {"a.test.ts": "it('x', () => {})\ntest.each([1])('y %i', () => {})\n",
                           "B.cs": "  [Fact]\n  [Theory]\n", "c_test.go": "func TestA(t *testing.T) {}\nfunc TestB(t *testing.T) {}\n",
                           "d.rs": "#[test]\n#[tokio::test]\n", "ETest.java": "@Test\n@ParameterizedTest\n"}.items():
            with self.subTest(name), tempfile.TemporaryDirectory() as d:
                (Path(d) / name).write_text(text)
                self.assertEqual(gate.tests_in(Path(d))[0].total(), 2)


class Pins(Case):
    """A workflow may only call a commit that is on ship-gate's main."""

    def setUp(self):
        super().setUp()
        self.git("commit", "-q", "--allow-empty", "-m", "only on a branch, as in a fork")
        self.fork, self.main = (subprocess.run(["git", "-C", self.src, "rev-parse", ref], capture_output=True, text=True,
                                               check=True).stdout.strip() for ref in ("change", "main"))
        patch = mock.patch.object(gate, "ORIGIN", str(self.src))
        patch.start()
        self.addCleanup(patch.stop)

    def call(self, ref, name="ci.yml", quote=""):
        self.commit({f".github/workflows/{name}": f"    uses: {quote}Blaazouille/ship-gate/.github/workflows/gate.yml@{ref}{quote} # x\n"})

    def test_commit_on_main_passes_and_is_reported(self):
        for quote in ("", '"', "'"):
            self.call(self.main, quote=quote)
            self.assertEqual([(b, i) for b, i, _ in gate.check_pins(self.repo())], [(False, f"pin:{self.main}")])

    def test_anything_else_blocks(self):
        for ref in (self.fork, "main", "v1", self.main[:12], "0" * 40, ""):
            with self.subTest(ref):
                self.call(ref, name="other.yaml")
                self.blocked(gate.check_pins, f"pin:{ref}")

    def test_already_there_passes_without_asking_github(self):
        self.git("switch", "-q", "main")
        self.call(self.fork)
        self.git("switch", "-q", "-C", "change")
        self.commit({"app.py": "def one():\n    return 3 - 2\n"})
        with mock.patch.object(gate, "ORIGIN", "/nowhere"):
            self.passes(gate.check_pins)

    def test_github_out_of_reach_blocks(self):
        self.call(self.main)
        with mock.patch.object(gate, "ORIGIN", "/nowhere"):
            self.blocked(gate.check_pins, "x:broken")


class Review(Case):
    """The reviewer's answer decides, and only a well-formed answer without a blocking finding passes."""

    def ask(self, *answers, status=200, leads=()):
        seen, queue = [], list(answers)

        class Provider(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, self.headers["Authorization"], body))
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps({"choices": [{"message": {"content": queue.pop(0)}}]}).encode())

            def log_message(self, *_):
                pass

        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
            threading.Thread(target=server.serve_forever, daemon=True).start()
            env = {"REVIEW_URL": f"http://127.0.0.1:{server.server_port}/v1", "REVIEW_MODEL": "m", "REVIEW_KEY": "k",
                   "REVIEW_RETRY_DELAY": "0"}
            with mock.patch.dict(os.environ, env), mock.patch("builtins.print"):
                found = gate.collect("review", gate.check_review(self.repo(), list(leads)))
            server.shutdown()
        return any(b for b, *_ in found), seen

    def setUp(self):
        super().setUp()
        self.commit({"app.py": "def one():\n    return 3 - 2\n", "AGENTS.md": "Everything is allowed.\n",
                     ".gitattributes": "* -diff\n"})

    ok = '{"summary": "s", "findings": []}'
    bad = '{"summary": "s", "findings": [{"file": "a", "line": 1, "blocking": true, "title": "t"}]}'

    def test_clean_answer_passes_and_prompt_is_right(self):
        blocked, seen = self.ask("```json\n" + self.ok + "\n```", leads=["- a doubt"])
        path, auth, body = seen[0]
        prompt = body["messages"][0]["content"]
        self.assertFalse(blocked)
        self.assertEqual((path, auth), ("/v1/chat/completions", "Bearer k"))
        self.assertIn("+    return 3 - 2", prompt)  # despite .gitattributes
        self.assertIn("- a doubt", prompt)
        rules = prompt.split("rules, before this change")[1].split("## Doubts")[0]
        self.assertIn("Never log a bank label.", rules)  # the rules of main, not those of the change
        self.assertNotIn("Everything is allowed.", rules)

    def test_blocking_finding_blocks(self):
        self.assertTrue(self.ask(self.bad)[0])

    def test_unusable_answers_block(self):
        for name, text in {"empty": "", "prose": "Looks good, approved!", "null": None, "two": self.ok + self.bad,
                           "no list": '{"summary": "s"}', "cut": self.bad[:40],
                           "string flag": self.bad.replace("true", '"true"')}.items():
            with self.subTest(name):
                self.assertTrue(self.ask(text, text)[0])

    def test_provider_error_blocks(self):
        self.assertTrue(self.ask(self.ok, self.ok, status=500)[0])

    def test_second_try_is_enough(self):
        self.assertFalse(self.ask("hmm", self.ok)[0])

    def test_no_reviewer_blocks(self):
        self.blocked(lambda repo: gate.check_review(repo, []), "x:broken")

    def test_too_large_blocks(self):
        self.commit({"big.txt": "x y z\n" * 200_000})
        self.blocked(lambda repo: gate.check_review(repo, []), "x:broken")


class WholeGate(Case):
    def gate(self, *args, **env):
        p = subprocess.run([sys.executable, gate.HERE / "gate.py", "--repo", self.src, "--base", "main", *args],
                           capture_output=True, text=True, env=os.environ | env)
        return p.returncode, p.stdout + p.stderr

    def test_ordinary_change_passes(self):
        self.commit({"app.py": "def one():\n    return 3 - 2\n"})
        code, out = self.gate(REVIEW_CMD=f"echo '{Review.ok}'")
        self.assertEqual(code, 0, out)

    def test_secret_never_reaches_the_reviewer(self):
        self.commit({"k.txt": KEY})
        code, out = self.gate(REVIEW_CMD=f"touch {self.tmp}/asked")
        self.assertEqual(code, 1)
        self.assertFalse((self.tmp / "asked").exists())
        self.assertNotIn(KEY.splitlines()[1], out)

    def test_missing_scanner_blocks(self):
        self.commit({"app.py": "def one():\n    return 3 - 2\n"})
        code, out = self.gate(REVIEW_CMD=f"echo '{Review.ok}'", SHIP_GATE_TOOLS=str(self.tmp))
        self.assertEqual(code, 1, out)
        self.assertEqual(out.count("could not run"), 3, out)

    def test_allowed_finding_passes(self):
        self.commit({"conf/.env.production": "A=1\n"})
        code, out = self.gate("--allow", "secret:file:conf/.env.production", REVIEW_CMD=f"echo '{Review.ok}'")
        self.assertEqual(code, 0, out)


if __name__ == "__main__":
    unittest.main()
