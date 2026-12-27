// Attacks on the automatic merge: node --test test_auto_merge.ts (Node 24, no package).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { decide, type File, GATE, MAX_FILES, NO_JASON, type Pr, type Project, rules, run } from "./auto_merge.ts";

const project: Project = {
	reserved: rules("app/main.ts # the window\ndb/ # saved data"),
	safetyTests: rules("test/access.test.ts"),
	checks: ["title"],
};
const bare: Project = { reserved: [], safetyTests: [], checks: [] };
const file = (filename: string, more: Partial<File> = {}): File => ({ filename, status: "modified", deletions: 1, ...more });
const green = [...GATE, "title"].map((name): [string, string | null] => [name, "success"]);
const pr = (more: Partial<Pr> = {}): Pr => ({
	draft: false,
	fork: false,
	title: "feat: a thing",
	body: "",
	labels: [],
	behind: 0,
	files: [file("src/x.ts")],
	checks: green,
	...more,
});
const human = (f: File, p = project) => decide(pr({ files: [f] }), p).human;

describe("what is reserved for Jason", () => {
	it("in every project, whether changed, added, removed or moved", () => {
		for (const path of [
			".github/workflows/ship-gate.yml",
			".github/dependabot.yml",
			".github/ISSUE_TEMPLATE/AGENTS.md",
			".github/ISSUE_TEMPLATE/deeper/x.md",
			".husky/pre-commit",
			".cursor/rules/any-tool.mdc",
			".claude/settings.json",
			"src/.claude/skills/x/run.sh",
			"src/.npmrc",
			"AGENTS.md",
			"claude.md",
			"src/Agents.override.md",
			"docs/skill.md",
			"package.json",
			"package-lock.json",
			"Package.json",
			"src/package.json",
			"api/requirements-dev.txt",
			"api/pyproject.toml",
			"api/uv.lock",
			"tsconfig.json",
			"check.sh",
			"requirements.txt",
			".npmrc",
			"new-tool.config.js",
		]) {
			for (const status of ["modified", "added", "removed"]) assert.equal(human(file(path, { status }), bare).length, 1, path);
			assert.equal(human(file("src/x.ts", { status: "renamed", previous_filename: path }), bare).length, 1, path);
			assert.equal(human(file(path, { status: "renamed", previous_filename: "src/x.ts" }), bare).length, 1, path);
		}
	});

	it("but not ordinary files", () => {
		for (const path of [
			"README.md",
			"CONTRIBUTING.md",
			"docs/adr/0001-stack.md",
			"src/x.ts",
			"src/latest.json",
			"src/app/main.ts",
			"test/x.test.ts",
			"src/.gitkeep",
			".github/pull_request_template.md",
			".github/ISSUE_TEMPLATE/bug.md",
		])
			assert.deepEqual(human(file(path)), [], path);
	});

	it("what the project adds, whatever the case of the letters", () => {
		assert.deepEqual(human(file("app/main.ts")), ["app/main.ts: the window"]);
		assert.deepEqual(human(file("db/a/b.sql")), ["db/a/b.sql: saved data"]);
		for (const path of ["App/Main.ts", "DB/x.sql"]) assert.equal(human(file(path)).length, 1, path);
		assert.equal(human(file("src/x.ts", { status: "renamed", previous_filename: "db/x.sql" })).length, 1);
		for (const path of ["app/main.tsx", "dbx/x.sql", "src/db/x.sql"]) assert.deepEqual(human(file(path)), [], path);
	});

	it("reads the project's list line by line", () => {
		assert.deepEqual(rules("\n  a/b.ts\r\n# a comment\nc d/ # why # really\n"), [
			{ path: "a/b.ts", why: "reserved by this project" },
			{ path: "c d/", why: "why # really" },
		]);
		assert.deepEqual(rules(undefined), []);
	});

	it("removed tests, and lines taken out of a safety test", () => {
		for (const path of ["test/a.ts", "src/a.test.ts", "tests/test_a.py", "api/test_a.py", "api/a_test.go", "src/FooTests.cs"]) {
			assert.equal(human(file(path, { status: "removed" })).length, 1, path);
			assert.equal(human(file("src/x.ts", { status: "renamed", previous_filename: path })).length, 1, path);
			assert.deepEqual(human(file(path)), [], path);
		}
		assert.equal(human(file("test/access.test.ts")).length, 1);
		assert.deepEqual(human(file("test/access.test.ts", { deletions: 0 })), []);
	});

	it("forks, the hold label, breaking changes and very large pull requests", () => {
		for (const more of [
			{ fork: true },
			{ labels: ["hold"] },
			{ title: "feat!: a thing" },
			{ title: "fix(db)!: a thing" },
			{ body: "Text\nBREAKING CHANGE: new format" },
			{ files: Array.from({ length: MAX_FILES }, (_, i) => file(`src/${i}.ts`)) },
		])
			assert.equal(decide(pr(more), project).human.length, 1, JSON.stringify(more).slice(0, 80));
	});
});

describe("packages", () => {
	const manifest = {
		version: "1.0.0",
		scripts: { test: "x" },
		dependencies: { a: "^1.0.0", g: "github:x/y" },
		devDependencies: { b: "2.0.0" },
		overrides: { c: "1.0.0" },
	};
	const entry = (name: string, version: string, more = {}) => ({
		version,
		resolved: `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`,
		integrity: "sha512-x",
		...more,
	});
	const lock = (more = {}) => ({
		packages: {
			"": { dependencies: { a: "^1.0.0" } },
			"node_modules/a": entry("a", "1.0.0"),
			"node_modules/@s/b": entry("@s/b", "2.0.0"),
			"node_modules/old-alias": entry("a", "1.0.0", { name: "a" }),
			...more,
		},
	});
	const change = (filename: string, base: object, head: object) =>
		human(file(filename, { base: JSON.stringify(base), content: JSON.stringify(head) })).length;

	it("lets versions change and packages go", () => {
		assert.equal(change("package.json", manifest, { ...manifest, dependencies: { a: "^1.3.0", g: "github:x/y" }, devDependencies: {} }), 0);
		assert.equal(change("package-lock.json", lock(), lock({ "node_modules/a": entry("a", "1.2.0") })), 0);
		assert.equal(change("package-lock.json", lock(), lock({ "node_modules/@s/b": entry("@s/b", "3.0.0") })), 0);
		assert.equal(change("package-lock.json", lock(), lock({ "node_modules/a/node_modules/@s/b": entry("@s/b", "3.0.0") })), 0);
	});

	it("leaves everything else in package.json to Jason", () => {
		for (const more of [
			{ dependencies: { ...manifest.dependencies, z: "1.0.0" } },
			{ dependencies: { a: "^2.0.0" } },
			{ dependencies: { a: "^11.0.0" } },
			{ dependencies: { a: "^0.9.0" } },
			{ dependencies: { a: "github:x/y" } },
			{ dependencies: { g: "github:x/z" } },
			{ dependencies: { a: "*" } },
			{ devDependencies: { a: "^1.0.0" } },
			{ optionalDependencies: { a: "^1.0.0" } },
			{ scripts: { test: "true" } },
			{ scripts: { ...manifest.scripts, postinstall: "x" } },
			{ overrides: {} },
			{ version: "1.0.1" },
			{ build: {} },
		])
			assert.equal(change("package.json", manifest, { ...manifest, ...more }), 1, JSON.stringify(more));
	});

	it("knows what a major version is", () => {
		for (const [from, to, reasons] of [
			["^0.3.1", "^0.3.9", 0],
			["^0.3.1", "^0.4.0", 1],
			["^0.0.3", "^0.0.4", 1],
			["1.2.3", "^1.2.4", 0],
			["^1.2.3", "^1.2.3-beta.1", 1],
		] as const)
			assert.equal(change("package.json", { dependencies: { a: from } }, { dependencies: { a: to } }), reasons, `${from} to ${to}`);
	});

	it("refuses a lock file that brings in anything else", () => {
		for (const more of [
			{ "node_modules/z": entry("z", "1.0.0") },
			{ "node_modules/a": entry("a", "2.0.0") }, // hidden in the lock file alone
			{ "": {}, "node_modules/a": entry("a", "2.0.0") },
			{ "node_modules/a": entry("a", "1.0.1", { resolved: "https://evil.example/a.tgz" }) },
			{ "node_modules/a": entry("z", "1.0.0") },
			{ "node_modules/a": entry("a", "1.0.0", { name: "z" }) },
			{ "node_modules/a": entry("a", "1.0.0", { integrity: undefined }) },
			{ "node_modules/old-alias": entry("a", "1.0.1", { name: "a" }) },
			{ "packages/a": entry("a", "1.0.0") },
			{ "src/node_modules/a": entry("a", "1.0.0") },
		])
			assert.equal(change("package-lock.json", lock(), lock(more)), 1, JSON.stringify(more));
		assert.equal(change("package-lock.json", lock(), {}), 1);
		assert.equal(human(file("package-lock.json", { base: "{}", content: "not json" })).length, 1);
	});
});

describe("what has to finish first", () => {
	it("waits", () => {
		for (const more of [
			{ draft: true },
			{ behind: 2 },
			{ files: [] },
			{ checks: [] },
			{ checks: [green[0]] },
			...green.flatMap(([name]) =>
				["skipped", "forged", null, undefined].map((conclusion) => ({
					checks: green.flatMap((c): Pr["checks"] => (c[0] !== name ? [c] : conclusion === undefined ? [] : [[name, conclusion]])),
				})),
			),
			{ checks: [...green, ["another check", "failure"]] as Pr["checks"] },
			{ checks: [...green, ["gate / scan", "failure"]] as Pr["checks"] },
		])
			assert.ok(decide(pr(more), project).waiting.length > 0, JSON.stringify(more));
	});

	it("merges a green, up-to-date change, whatever its own old verdict says", () => {
		assert.deepEqual(decide(pr({ checks: [...green, [NO_JASON, "failure"]] }), project), { human: [], waiting: [] });
	});
});

describe("run", () => {
	const tree = [
		...["app/main.ts", "test/access.test.ts"].map((path) => ({ path, type: "blob" })),
		{ path: "db", type: "tree" },
	];
	const play = async (
		files: File[],
		{
			dryRun = false,
			failMerges = 0,
			app = "github-actions",
			labels = [] as { name: string }[],
			holdAfterRefusal = false,
			duringWait = {} as { hold?: boolean; sha?: string; failReads?: number },
			failDelete = false,
			onMain = tree,
			truncated = false,
			hiddenChecks = 0,
			earlier = [] as { id: number; name: string; status: string; conclusion: string | null; app: { slug: string } }[],
			retryMs = 0,
			times = [] as number[],
		} = {},
	) => {
		const calls: string[] = [];
		const details = { title: "fix: x", body: "", isDraft: false, isCrossRepository: false, headRefName: "fix/a#b", headRefOid: "abc", labels };
		const gh = async (args: string[]): Promise<string> => {
			const line = args.join(" ");
			if (line.startsWith("pr list")) return JSON.stringify([{ number: 7 }]);
			if (line.includes("git/trees/main")) return JSON.stringify({ tree: onMain, truncated });
			if (line.startsWith("pr view 7") && calls.at(-1) === "conclusion=success" && (duringWait.failReads ?? 0) > 0) {
				duringWait.failReads!--;
				throw new Error("GitHub is down");
			}
			if (line.startsWith("pr view 7")) return JSON.stringify(details);
			if (line.includes("compare/main...")) return JSON.stringify({ files, behind_by: 0 });
			if (/commits\/\w+\/check-runs/.test(line)) {
				const check_runs = [...green.map(([name, conclusion]) => ({ name, conclusion, app: { slug: app } })), ...earlier];
				return JSON.stringify({ check_runs, total_count: check_runs.length + hiddenChecks });
			}
			times.push(performance.now());
			if (line.includes("conclusion=success")) {
				if (duringWait.hold) labels.push({ name: "hold" });
				details.headRefOid = duringWait.sha ?? "abc";
			}
			const state = /conclusion=\w+|status=in_progress/.exec(line)?.[0];
			calls.push(args[0] === "pr" || !state ? line : `${/PATCH \S+ /.exec(line)?.[0] ?? ""}${state}`);
			if (line.startsWith("pr merge") && failMerges-- > 0) {
				if (holdAfterRefusal) labels.push({ name: "hold" });
				throw new Error("refused");
			}
			if (line.includes("DELETE") && failDelete) throw new Error("already gone");
			return "";
		};
		return { ...(await run(gh, () => {}, project, dryRun, retryMs)), calls };
	};
	const [GREEN, RED, WAITING] = ["conclusion=success", "conclusion=failure", "status=in_progress"];
	const merge = "pr merge 7 --squash --match-head-commit abc";
	const cleanup = "api -X DELETE repos/{owner}/{repo}/git/refs/heads/fix/a%23b";
	const ordinary = [file("src/x.ts")];

	it("posts green, merges that exact commit, then deletes its branch", async () => {
		assert.deepEqual(await play(ordinary), { ok: true, calls: [GREEN, merge, cleanup] });
		assert.deepEqual(await play(ordinary, { failDelete: true }), { ok: true, calls: [GREEN, merge, cleanup] });
	});

	it("gives GitHub time to count the green check before it merges", async () => {
		const times: number[] = [];
		await play(ordinary, { retryMs: 60, times });
		assert.ok(times[1] - times[0] > 50);
	});

	it("takes the green back when something changes during the wait", async () => {
		for (const duringWait of [{ hold: true }, { sha: "def" }])
			assert.deepEqual(await play(ordinary, { duringWait }), { ok: true, calls: [GREEN, RED] });
	});

	it("takes the green back when GitHub does not answer after the wait", async () => {
		assert.deepEqual(await play(ordinary, { duringWait: { failReads: 1 } }), { ok: true, calls: [GREEN, RED, GREEN, merge, cleanup] });
		assert.deepEqual(await play(ordinary, { duringWait: { failReads: 3 } }), { ok: false, calls: [GREEN, RED, GREEN, RED, GREEN, RED] });
	});

	it("takes the green back when GitHub keeps refusing", async () => {
		assert.deepEqual(await play(ordinary, { failMerges: 1 }), { ok: true, calls: [GREEN, merge, RED, GREEN, merge, cleanup] });
		assert.deepEqual(await play(ordinary, { failMerges: 3 }), { ok: false, calls: [GREEN, merge, RED, GREEN, merge, RED, GREEN, merge, RED] });
	});

	it("stops when Jason puts it on hold between two attempts", async () => {
		const { calls } = await play(ordinary, { failMerges: 1, holdAfterRefusal: true });
		assert.deepEqual(calls, [GREEN, merge, RED, WAITING]);
	});

	it("leaves what is reserved waiting, and never merges it", async () => {
		assert.deepEqual(await play([file("app/main.ts")]), { ok: true, calls: [WAITING] });
		assert.deepEqual(await play(ordinary, { labels: [{ name: "hold" }] }), { ok: true, calls: [WAITING] });
	});

	it("updates the check it left waiting, and no other", async () => {
		const check = (more = {}) => ({ id: 5, name: NO_JASON, status: "in_progress", conclusion: null, app: { slug: "github-actions" }, ...more });
		const update = "PATCH repos/{owner}/{repo}/check-runs/5 ";
		assert.deepEqual((await play([file("app/main.ts")], { earlier: [check()] })).calls, [update + WAITING]);
		// Jason took the label off and ran the gate again.
		assert.deepEqual((await play(ordinary, { earlier: [check()] })).calls, [update + GREEN, merge, cleanup]);
		// A merge that fails afterwards leaves a red check on top of the green one.
		assert.deepEqual((await play(ordinary, { earlier: [check()], duringWait: { hold: true } })).calls, [update + GREEN, RED]);
		for (const other of [{ status: "completed", conclusion: "failure" }, { app: { slug: "some-agent" } }])
			assert.deepEqual((await play([file("app/main.ts")], { earlier: [check(other)] })).calls, [WAITING]);
	});

	it("posts red when a listed path protects nothing: misspelled, moved, or a folder without its slash", async () => {
		for (const onMain of [tree.slice(1), tree.slice(0, 2), [...tree.slice(1), { path: "app/main.ts", type: "tree" }]])
			assert.deepEqual(await play(ordinary, { onMain }), { ok: true, calls: [RED] });
		await assert.rejects(play(ordinary, { truncated: true }));
	});

	it("does nothing when it cannot trust or read every check", async () => {
		assert.deepEqual(await play(ordinary, { app: "some-agent" }), { ok: true, calls: [] });
		assert.deepEqual(await play(ordinary, { hiddenChecks: 1 }), { ok: false, calls: [] });
	});

	it("changes nothing in a dry run", async () => {
		for (const files of [ordinary, [file("app/main.ts")]]) assert.deepEqual(await play(files, { dryRun: true }), { ok: true, calls: [] });
	});
});

describe("workflow", () => {
	const yml = readFileSync(new URL(".github/workflows/merge.yml", import.meta.url), "utf8");

	it("never holds the project's files, and refuses events that a branch can shape", () => {
		assert.equal(yml.match(/actions\/checkout@/g)?.length, 1);
		assert.match(yml, /repository: Blaazouille\/ship-gate .*\n\s+ref: \$\{\{ job\.workflow_sha \}\}/);
		assert.match(yml, /run: test "\$EVENT" = workflow_run\n/);
		assert.doesNotMatch(yml, /secrets\./);
	});

	it("passes every input through the environment, and pins every action to a commit", () => {
		for (const [, script] of yml.matchAll(/run: (.*)/g)) assert.doesNotMatch(script, /\$\{\{/);
		for (const [, ref] of yml.matchAll(/uses: \S+@(\S+)/g)) assert.match(ref, /^[0-9a-f]{40}$/);
	});
});
