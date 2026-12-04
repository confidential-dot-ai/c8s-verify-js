import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { parse } from "yaml";

// npm publishes through OIDC trusted publishing, bound to the `release`
// environment. These checks keep a registry token or an ungated OIDC grant from
// creeping back into the workflows.

const WORKFLOWS = join(dirname(fileURLToPath(import.meta.url)), "..", ".github", "workflows");

interface Step {
  uses?: string;
  run?: string;
  env?: Record<string, unknown>;
}

interface Job {
  needs?: string | string[];
  environment?: string | { name?: string };
  permissions?: string | Record<string, string>;
  env?: Record<string, unknown>;
  steps?: Step[];
}

interface Workflow {
  permissions?: string | Record<string, string>;
  env?: Record<string, unknown>;
  jobs: Record<string, Job>;
}

const workflows = readdirSync(WORKFLOWS)
  .filter((name) => /\.ya?ml$/.test(name))
  .map((name) => {
    const text = readFileSync(join(WORKFLOWS, name), "utf8");
    return { name, text, workflow: parse(text) as Workflow };
  });

function grantsIdToken(permissions: Job["permissions"]): boolean {
  if (permissions === "write-all") return true;
  return typeof permissions === "object" && permissions["id-token"] === "write";
}

function environmentName(job: Job): string | undefined {
  return typeof job.environment === "string" ? job.environment : job.environment?.name;
}

const releaseWorkflow = workflows.find((w) => w.name === "release.yml")?.workflow;

test("workflows exist", () => {
  assert.ok(workflows.length > 0, `no workflows found in ${WORKFLOWS}`);
  assert.ok(releaseWorkflow, "release.yml not found");
});

test("no workflow uses an npm registry token", () => {
  for (const { name, text, workflow } of workflows) {
    assert.ok(
      !/secrets\s*(\.\s*NPM_TOKEN|\[\s*['"]NPM_TOKEN)/i.test(text),
      `${name}: references secrets.NPM_TOKEN`,
    );
    const envs = [
      workflow.env,
      ...Object.values(workflow.jobs).flatMap((job) => [
        job.env,
        ...(job.steps ?? []).map((step) => step.env),
      ]),
    ];
    for (const env of envs) {
      const token = env?.NODE_AUTH_TOKEN;
      assert.ok(
        typeof token !== "string" || !token.includes("secrets."),
        `${name}: NODE_AUTH_TOKEN is set from a secret`,
      );
    }
  }
});

test("no workflow grants id-token: write at the top level", () => {
  for (const { name, workflow } of workflows) {
    assert.equal(grantsIdToken(workflow.permissions), false, name);
  }
});

test("every job granted id-token: write runs in the release environment", () => {
  for (const { name, workflow } of workflows) {
    for (const [id, job] of Object.entries(workflow.jobs)) {
      if (!grantsIdToken(job.permissions)) continue;
      assert.equal(environmentName(job), "release", `${name}: job ${id}`);
    }
  }
});

test("release.yml publishes from the release environment, after the tag-on-main guard", () => {
  const jobs = releaseWorkflow!.jobs;
  const publishers = Object.entries(jobs).filter(([, job]) =>
    (job.steps ?? []).some((step) => step.run?.includes("npm publish")),
  );
  assert.deepEqual(
    publishers.map(([id]) => id),
    ["publish"],
  );
  const publish = jobs.publish;
  assert.equal(environmentName(publish), "release");
  assert.ok(grantsIdToken(publish.permissions), "publish job lacks id-token: write");

  const needs = [publish.needs ?? []].flat();
  const guards = needs.filter((id) =>
    (jobs[id]?.steps ?? []).some((step) =>
      step.run?.includes('git merge-base --is-ancestor "$GITHUB_SHA" origin/main'),
    ),
  );
  assert.ok(guards.length > 0, "publish does not depend on a tag-on-main check");
});

// The OIDC grant covers every step of the job, so dependency code must stay out.
test("release.yml publish job runs no dependency code", () => {
  for (const step of releaseWorkflow!.jobs.publish.steps ?? []) {
    const run = (step.run ?? "")
      .split("\n")
      .filter((line) => !line.trim().startsWith("#"))
      .join("\n");
    assert.ok(!step.uses?.startsWith("actions/checkout"), "publish job checks out the repository");
    assert.doesNotMatch(
      run,
      /\bnpm (ci|i|install|run|run-script|test|exec|pack|rebuild)\b|\bnpx /,
      run,
    );
    if (run.includes("npm publish")) assert.match(run, /--ignore-scripts/);
  }
});
