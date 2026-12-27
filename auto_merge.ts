// Merges the pull requests that passed the gate and touch nothing reserved for Jason, and leaves the others waiting on a
// check that GitHub requires. Run by .github/workflows/merge.yml with a token that can write to the project, so it
// never loads a file of the project: it only reads what the GitHub API says about the change.
// By hand: GH_REPO=owner/project RESERVED=... node auto_merge.ts --dry-run (needs gh and Node 24, no package).
import process from "node:process";

export type File = {
	filename: string;
	status: string;
	previous_filename?: string;
	deletions: number;
	/** Text on the branch and on main, read for package.json and package-lock.json only. */
	content?: string;
	base?: string;
};
export type Pr = {
	draft: boolean;
	fork: boolean;
	title: string;
	body: string;
	labels: string[];
	behind: number;
	files: File[];
	/** Every check run on the head commit. The conclusion is null while it runs, "forged" if GitHub Actions did not post it. A name can repeat. */
	checks: [name: string, conclusion: string | null][];
};
type Rule = { path: string; why: string };
/** What a project adds to the rules below. It can only add: nothing here takes one away. */
export type Project = { reserved: Rule[]; safetyTests: Rule[]; checks: string[] };

/** A missing one blocks the merge, so a renamed job cannot drop out unseen. Commit statuses are ignored: anyone who can push could post them. */
export const GATE = ["gate / scan", "gate / check"];
/** In progress with the reasons while a change waits for Jason, or green just before the merge. Required by the ruleset, so an agent cannot merge what waits for Jason. */
export const NO_JASON = "may merge without Jason";
export const MAX_FILES = 100;

const MANIFESTS = ["package.json", "package-lock.json"];

/** What the gate cannot judge, in any project: the gate itself, code that runs on Jason's computer, what gets installed. */
const COMMON: [RegExp, string][] = [
	[/(^|\/)(AGENTS|CLAUDE|GEMINI|SKILL)(\.[\w-]+)*\.md$/i, "instructions that agents follow"],
	[
		/(^|\/)\.(?!gitkeep$|github\/(ISSUE_TEMPLATE\/[^/]+|pull_request_template\.md)$)/i,
		"the gate, agent settings, or hooks that run on Jason's computer",
	],
	[
		/\/(package(-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-(lock|workspace)\.yaml|bun\.lockb?|[jt]sconfig[^/]*\.json|pyproject\.toml|setup\.(py|cfg)|[^/]*requirements[^/]*\.(txt|in)|(uv|poetry|Cargo)\.lock|Pipfile(\.lock)?|go\.(mod|sum|work)|Cargo\.toml|Gemfile(\.lock)?|composer\.(json|lock)|[^/]+\.(cs|fs|vb)proj|pom\.xml|[^/]+\.gradle(\.kts)?)$/i,
		"what gets installed or built, in a second place",
	],
	// Exact case on purpose: `Package.json` is not the file whose content is compared below.
	[/^(?!(README|CONTRIBUTING)\.md$|package(-lock)?\.json$)[^/]+$/, "build, test, package or deployment settings"],
];
const TEST = /(^|\/)(tests?|__tests__)\/|(^|\/)(test_|conftest\.)|[._-](test|spec)\.\w+$|[a-z\d]Tests?\.\w+$/;

/** One path per line, a folder ends with `/`, and ` # ` starts the reason. */
export const rules = (text = "", why = "reserved by this project"): Rule[] =>
	text
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line && !line.startsWith("#"))
		.map((line) => {
			const [path, ...reason] = line.split(/\s+#\s+/);
			return { path, why: reason.join(" # ") || why };
		});

// Upper and lower case count as the same: on Windows and macOS they are the same file.
const covers = ({ path }: Rule, file: string): boolean =>
	path.endsWith("/") ? file.toLowerCase().startsWith(path.toLowerCase()) : file.toLowerCase() === path.toLowerCase();

type Json = Record<string, unknown>;
const entries = (o: unknown): [string, unknown][] => Object.entries((o ?? {}) as Json);

/** What a caret keeps: 1 for ^1.2.3, 0.3 for ^0.3.1, 0.0.3 for ^0.0.3. Undefined for anything but a plain version. */
const series = (version: unknown): string | undefined =>
	/^\^?(?=\d+\.\d+\.\d+$)(0\.0\.\d+|0\.\d+|\d+)/.exec(String(version))?.[1];
const keepsMajor = (before: unknown, after: unknown): boolean =>
	before === after || (series(after) !== undefined && series(after) === series(before));

/** package.json: packages already there may change version, not major version, and packages may go. Nothing else. */
const onlyVersions = (base: Json, head: Json): boolean => {
	const lists = ["dependencies", "devDependencies"];
	const rest = (p: Json) => JSON.stringify(entries(p).filter(([k]) => !lists.includes(k)));
	return (
		rest(base) === rest(head) &&
		lists.every((list) => {
			const before = new Map(entries(base[list]));
			return entries(head[list]).every(([name, version]) => before.has(name) && keepsMajor(before.get(name), version));
		})
	);
};

/**
 * package-lock.json: no package new to the project, and each one is the npm archive its name and version say.
 * The project's own packages keep their major version. What they bring along is their business.
 */
const onlyKnownPackages = (base: Json, head: Json): boolean => {
	const [before, after] = [base, head].map((lock) => new Map(entries(lock.packages).filter(([path]) => path !== ""))) as Map<string, Json>[];
	const nameOf = (path: string) => path.split("node_modules/").at(-1) as string;
	const known = new Set([...before.keys()].map(nameOf));
	const root = (base.packages as Json | undefined)?.[""] as Json | undefined;
	const own = new Set([...entries(root?.dependencies), ...entries(root?.devDependencies)].map(([name]) => `node_modules/${name}`));
	return (
		after.size > 0 &&
		[...after].every(([path, p]) => {
			const old = before.get(path);
			if (JSON.stringify(old) === JSON.stringify(p)) return true;
			const name = nameOf(path);
			return (
				known.has(name) &&
				path.startsWith("node_modules/") &&
				p.name === undefined && // another package under this name
				p.resolved === `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${p.version}.tgz` &&
				/^sha512-/.test(String(p.integrity)) &&
				(!own.has(path) || keepsMajor(old?.version, p.version))
			);
		})
	);
};

const keepsPackages = (f: File): boolean => {
	try {
		const [base, head] = [f.base, f.content].map((t) => JSON.parse(t ?? ""));
		return f.filename === "package.json" ? onlyVersions(base, head) : onlyKnownPackages(base, head);
	} catch {
		return false;
	}
};

const fileReason = (f: File, project: Project): string | null => {
	const paths = [f.filename, f.previous_filename ?? f.filename];
	for (const path of paths) {
		for (const [pattern, why] of COMMON) if (pattern.test(path)) return `${path}: ${why}`;
		for (const rule of project.reserved) if (covers(rule, path)) return `${path}: ${rule.why}`;
	}
	if (paths.some((p) => MANIFESTS.includes(p)) && (f.status !== "modified" || !keepsPackages(f)))
		return `${f.filename}: a new package, a major version, or more than versions`;
	if (paths.some((p) => TEST.test(p)) && ["removed", "renamed"].includes(f.status))
		return `${paths[1]}: removes or moves a test file`;
	if (f.deletions > 0 && project.safetyTests.some((rule) => paths.some((p) => covers(rule, p))))
		return `${f.filename}: removes lines from a safety test`;
	return null;
};

/** `human`: only Jason can lift it. `waiting`: the agent or the gate still has something to do. */
export const decide = (pr: Pr, project: Project): { human: string[]; waiting: string[] } => {
	const human = pr.files.flatMap((f) => fileReason(f, project) ?? []);
	if (pr.files.length >= MAX_FILES) human.push(`${MAX_FILES} files or more`);
	if (pr.fork) human.push("comes from a fork");
	if (pr.labels.includes("hold")) human.push("label hold");
	if (/^\w+(\([^)]*\))?!:/.test(pr.title) || /^(\* )?BREAKING[ -]CHANGE: /m.test(pr.body)) human.push("breaking change");

	const waiting: string[] = [];
	if (pr.files.length === 0) waiting.push("no changed file");
	if (pr.draft) waiting.push("draft");
	if (pr.behind > 0) waiting.push(`behind main by ${pr.behind}`);
	// Success only: a skipped gate has checked nothing.
	for (const name of [...GATE, ...project.checks])
		if (!pr.checks.some(([n, c]) => n === name && c === "success")) waiting.push(`${name}: no success yet`);
	for (const [name, conclusion] of pr.checks)
		if (name !== NO_JASON && !["success", "skipped", "neutral"].includes(conclusion ?? ""))
			waiting.push(`${name}: ${conclusion ?? "running"}`);
	return { human, waiting };
};

type Gh = (args: string[]) => Promise<string>;
type Details = {
	headRefName: string;
	title: string;
	body: string;
	isDraft: boolean;
	isCrossRepository: boolean;
	headRefOid: string;
	labels: { name: string }[];
};
const REPO = "repos/{owner}/{repo}";

const load = async (gh: Gh, number: number): Promise<{ sha: string; branch: string; open?: number; pr: Pr }> => {
	const fields = "title,body,isDraft,isCrossRepository,headRefName,headRefOid,labels";
	const p: Details = JSON.parse(await gh(["pr", "view", String(number), "--json", fields]));
	const sha = p.headRefOid;
	// The files of this commit, not of the pull request: its branch can move while this runs.
	const compare: { files: File[]; behind_by: number } = JSON.parse(await gh(["api", `${REPO}/compare/main...${sha}?per_page=1`]));
	const runs: { total_count: number; check_runs: { id: number; name: string; status: string; conclusion: string | null; app: { slug: string } | null }[] } = JSON.parse(
		await gh(["api", `${REPO}/commits/${sha}/check-runs?per_page=100`]),
	);
	if (runs.total_count > runs.check_runs.length) throw new Error("too many checks to read them all");
	const read = (path: string, ref: string) =>
		gh(["api", "-H", "Accept: application/vnd.github.raw", `${REPO}/contents/${path}?ref=${ref}`]);
	for (const f of compare.files)
		if (MANIFESTS.includes(f.filename) && f.status === "modified") {
			f.content = await read(f.filename, sha);
			f.base = await read(f.filename, "main");
		}
	const pr: Pr = {
		draft: p.isDraft,
		fork: p.isCrossRepository,
		title: p.title,
		body: p.body.replaceAll("\r\n", "\n"),
		labels: p.labels.map((l) => l.name),
		behind: compare.behind_by,
		files: compare.files,
		checks: runs.check_runs.map((c) => [c.name, c.app?.slug === "github-actions" ? c.conclusion : "forged"]),
	};
	const open = runs.check_runs.find((c) => c.name === NO_JASON && c.app?.slug === "github-actions" && c.status !== "completed")?.id;
	return { sha, branch: p.headRefName, open, pr };
};

/** A path that is misspelled, or whose file has moved, would protect nothing without anyone noticing. */
const notOnMain = async (gh: Gh, project: Project): Promise<string[]> => {
	const listed = [...project.reserved, ...project.safetyTests];
	if (!listed.length) return [];
	const { tree, truncated }: { tree: { path: string; type: string }[]; truncated: boolean } = JSON.parse(
		await gh(["api", `${REPO}/git/trees/main?recursive=1`]),
	);
	if (truncated) throw new Error("the project has too many files to check the reserved list");
	const there = new Set(tree.map((t) => (t.type === "tree" ? `${t.path}/` : t.path)));
	return listed.filter(({ path }) => !there.has(path)).map(({ path }) => `${path}: listed in the merge workflow, but not on main`);
};

export const run = async (
	gh: Gh,
	log: (s: string) => void,
	project: Project,
	dryRun = false,
	retryMs = 5_000,
): Promise<{ ok: boolean }> => {
	const list: { number: number }[] = JSON.parse(
		await gh(["pr", "list", "--state", "open", "--base", "main", "-L", "100", "--json", "number"]),
	);
	const stale = await notOnMain(gh, project);
	let ok = true;
	/**
	 * GitHub blocks the merge while a required check is in progress, as it does when it failed, but shows it as waiting.
	 * `open` is a check left in progress earlier: it is updated, because a second one would leave it waiting forever.
	 */
	const verdict = (sha: string, state: "success" | "failure" | "waiting", reasons: string[], open?: number) => {
		const values = {
			...(open ? {} : { name: NO_JASON, head_sha: sha }),
			...(state === "waiting" ? { status: "in_progress" } : { status: "completed", conclusion: state }),
			"output[title]": { success: "Nothing reserved for Jason", failure: "Not merged", waiting: "Waiting for Jason" }[state],
			"output[summary]": reasons.map((r) => `- ${r}`).join("\n") || "The list is in this project's merge workflow and in ship-gate.",
		};
		const target = open ? ["-X", "PATCH", `${REPO}/check-runs/${open}`] : [`${REPO}/check-runs`];
		return gh(["api", ...target, ...Object.entries(values).flatMap(([k, v]) => ["-f", `${k}=${v}`])]);
	};
	const judge = async (number: number): Promise<void> => {
		const look = async () => {
			const { pr, ...rest } = await load(gh, number);
			const { human, waiting } = decide(pr, project);
			return { ...rest, human: [...stale, ...human], waiting };
		};
		// A refused merge is tried again from the start: the title, the labels or the branch may have changed.
		for (let attempt = 1; attempt <= 3; attempt++) {
			const { sha, branch, open, human, waiting } = await look();
			if (human.length) log(`#${number} needs Jason: ${human.join("; ")}`);
			if (waiting.length) log(`#${number} waits: ${waiting.join("; ")}`);
			if (dryRun && !human.length && !waiting.length) log(`#${number} would be merged`);
			// A list that protects nothing is a fault to repair, not a change to look at.
			if (human.length && !dryRun) await verdict(sha, stale.length ? "failure" : "waiting", human, open);
			if (human.length || waiting.length || dryRun) return;
			await verdict(sha, "success", [], open);
			try {
				// GitHub can take a few seconds to count the green check.
				await new Promise((resolve) => setTimeout(resolve, attempt * retryMs));
				const now = await look();
				if (now.sha !== sha || now.human.length || now.waiting.length) {
					await verdict(sha, "failure", ["it changed just before the merge: run the gate again", ...now.human]);
					log(`#${number} changed just before the merge`);
					return;
				}
				await gh(["pr", "merge", String(number), "--squash", "--match-head-commit", sha]);
				log(`#${number} merged`);
			} catch (error) {
				// Never leaves the green check behind: with it, anyone could merge later.
				await verdict(sha, "failure", ["the automatic merge failed: run the gate again"]);
				if (attempt === 3) throw error;
				continue;
			}
			// GitHub's own setting leaves the branch of an automatic merge in place. A branch left behind is not a failure.
			const path = branch.split("/").map(encodeURIComponent).join("/");
			await gh(["api", "-X", "DELETE", `${REPO}/git/refs/heads/${path}`]).catch((error) =>
				log(`#${number}: branch not deleted: ${error}`),
			);
			return;
		}
	};
	for (const { number } of list)
		try {
			// One by one: a merge just above puts the next pull request behind main.
			await judge(number);
		} catch (error) {
			ok = false;
			log(`#${number} failed: ${error}`);
		}
	return { ok };
};

if (import.meta.main) {
	const { execFile } = await import("node:child_process");
	const { promisify } = await import("node:util");
	const exec = promisify(execFile);
	const gh: Gh = async (args) => (await exec("gh", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })).stdout;
	const { RESERVED, SAFETY_TESTS, REQUIRED_CHECKS } = process.env;
	const project = { reserved: rules(RESERVED), safetyTests: rules(SAFETY_TESTS), checks: rules(REQUIRED_CHECKS).map((r) => r.path) };
	// On one line: a file name could otherwise start a line that GitHub Actions reads as a command.
	const log = (s: string) => console.log(s.replace(/[\r\n]+/g, " "));
	const { ok } = await run(gh, log, project, process.argv.includes("--dry-run"));
	process.exitCode = ok ? 0 : 1;
}
