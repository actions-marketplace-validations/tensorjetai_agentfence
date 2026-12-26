import { describe, expect, it } from "vitest";
import { scanWorkflow } from "../src/index.js";

const scan = (source: string, path = ".github/workflows/test.yml") =>
  scanWorkflow({ path, source }).findings.filter((f) => !f.suppressed);

const rules = (yaml: string) => scan(yaml).map((f) => f.ruleId);

describe("wild-scan 2026-12-26 false-positive regressions", () => {
  describe("AF003 same-repository gates on workflow_run / pull_request_target", () => {
    it("suppresses AF003 on workflow_run gated by head_repository.full_name == github.repository or workflow_dispatch (openxla/tokamax)", () => {
      const yaml = `
name: Publish to PyPI
on:
  workflow_dispatch:
  workflow_run:
    workflows: ["CI-Nightly"]
    types: [completed]
    branches: [main]
jobs:
  tests:
    if: github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
  pypi-publish:
    needs: tests
    if: >-
      !cancelled() && (
      (github.event_name == 'workflow_dispatch' && needs.tests.result == 'success') ||
      (github.event.workflow_run.conclusion == 'success' &&
       github.event.workflow_run.head_branch == 'main' &&
       github.event.workflow_run.head_repository.full_name == github.repository))
    runs-on: ubuntu-latest
    permissions:
      id-token: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: \${{ github.event.workflow_run.head_sha || github.sha }}
          persist-credentials: false
`;
      expect(rules(yaml)).not.toContain("AF003");
    });

    it("suppresses AF003 on workflow_run with env-resolved DEPLOYED_SHA gated by same-repo check (ag-grid/ag-grid resolve job)", () => {
      const yaml = `
name: Doc Tests Changed
on:
  workflow_dispatch:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
env:
  DEPLOYED_SHA: \${{ github.event.workflow_run.head_sha || github.sha }}
permissions:
  contents: write
jobs:
  resolve:
    if: >
      github.event_name == 'workflow_dispatch' ||
      (github.event.workflow_run.conclusion == 'success' &&
       github.event.workflow_run.event == 'push' &&
       github.event.workflow_run.head_repository.full_name == github.repository)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: \${{ env.DEPLOYED_SHA }}
`;
      expect(rules(yaml)).not.toContain("AF003");
    });

    it("suppresses AF003 on pull_request_target gated by head.repo.full_name == github.repository (RaoFoundation/subtensor)", () => {
      const yaml = `
name: Apply-Benchmark-Patch
on:
  pull_request_target:
    types: [labeled]
permissions:
  contents: write
jobs:
  apply:
    if: >-
      github.event.label.name == 'apply-benchmark-patch' &&
      github.event.pull_request.head.repo.full_name == github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5
        with:
          repository: \${{ github.repository }}
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false
`;
      expect(rules(yaml)).not.toContain("AF003");
    });

    it("accepts reversed operand order (github.repository == head_repository.full_name)", () => {
      const yaml = `
name: Same Repo Reversed
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  publish:
    if: github.repository == github.event.workflow_run.head_repository.full_name
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`;
      expect(rules(yaml)).not.toContain("AF003");
    });

    it("STILL DETECTS AF003 when same-repo check uses != instead of ==", () => {
      const yaml = `
name: Negated Operator
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  publish:
    if: github.event.workflow_run.head_repository.full_name != github.repository
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`;
      expect(rules(yaml)).toContain("AF003");
    });

    it("STILL DETECTS AF003 when negated with !(...)", () => {
      const yaml = `
name: Negated Group
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  publish:
    if: !(github.event.workflow_run.head_repository.full_name == github.repository)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`;
      expect(rules(yaml)).toContain("AF003");
    });

    it("STILL DETECTS AF003 when an OR branch lacks a gate", () => {
      const yaml = `
name: OR Escape
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  publish:
    if: github.event.workflow_run.head_repository.full_name == github.repository || github.event_name == 'workflow_run'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`;
      expect(rules(yaml)).toContain("AF003");
    });

    it("STILL DETECTS AF003 for self-comparison tautology", () => {
      const yaml = `
name: Tautology
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: write
jobs:
  apply:
    if: github.event.pull_request.head.repo.full_name == github.event.pull_request.head.repo.full_name
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
`;
      expect(rules(yaml)).toContain("AF003");
    });

    it("STILL DETECTS AF003 when workflow has mismatched outer parens (a) && (b)", () => {
      const yaml = `
name: Mismatched Parens
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: write
jobs:
  publish:
    if: (github.event_name == 'workflow_run') && (github.event.workflow_run.conclusion == 'success')
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.workflow_run.head_sha }}
`;
      expect(rules(yaml)).toContain("AF003");
    });
  });

  describe("pull_request.user.login allowlist gates (dyad-sh/dyad, ton-blockchain/ton)", () => {
    it("suppresses AF003 and AF004 on pull_request_target gated by fromJSON allowlist of pull_request.user.login (dyad-sh/dyad)", () => {
      const yaml = `
name: Claude Windows PR Review
on:
  pull_request_target:
    types: [opened, synchronize, ready_for_review, reopened, closed]
permissions: {}
jobs:
  windows-review:
    if: >-
      github.event.action != 'closed' &&
      contains(
        fromJSON('["wwwillchen","keppo-bot","keppo-bot[bot]","dyad-assistant"]'),
        github.event.pull_request.user.login
      )
    runs-on: windows-2022
    permissions:
      contents: read
      pull-requests: read
    steps:
      - uses: actions/checkout@v5
        with:
          repository: \${{ github.event.pull_request.head.repo.full_name }}
          ref: \${{ github.event.pull_request.head.sha }}
          persist-credentials: false
      - uses: anthropics/claude-code-action@v1
        with:
          anthropic_api_key: \${{ secrets.ANTHROPIC_API_KEY }}
          prompt: "Review PR"
`;
      const found = rules(yaml);
      expect(found).not.toContain("AF003");
      expect(found).not.toContain("AF004");
    });

    it("suppresses AF003 and AF004 on pull_request_target gated by OR list of pull_request.user.login (ton-blockchain/ton)", () => {
      const yaml = `
name: Codex auto review
on:
  pull_request_target:
    types: [opened, reopened, synchronize]
jobs:
  codex:
    if: |
      github.event.pull_request.draft == false && (
        github.event.pull_request.user.login == 'EmelyanenkoK' ||
        github.event.pull_request.user.login == 'tolya-yanot' ||
        github.event.pull_request.user.login == 'dependabot[bot]'
      )
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
        with:
          ref: refs/pull/\${{ github.event.pull_request.number }}/merge
      - uses: openai/codex-action@c25d10f3f498316d4b2496cc4c6dd58057a7b031
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: "Review PR"
`;
      const found = rules(yaml);
      expect(found).not.toContain("AF003");
      expect(found).not.toContain("AF004");
    });

    it("STILL DETECTS AF004 when pull_request.user.login gates an issue_comment workflow", () => {
      const yaml = `
name: Comment Trigger Misuse
on:
  pull_request_target:
    types: [opened]
  issue_comment:
    types: [created]
permissions:
  pull-requests: write
jobs:
  codex:
    if: github.event.pull_request.user.login == 'maintainer'
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@c25d10f3f498316d4b2496cc4c6dd58057a7b031
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: \${{ github.event.comment.body }}
`;
      expect(rules(yaml)).toContain("AF004");
    });

    it("STILL DETECTS AF004 when pull_request.user.login gate uses != instead of ==", () => {
      const yaml = `
name: Negated Login
on:
  pull_request_target:
    types: [opened]
permissions:
  contents: write
jobs:
  codex:
    if: github.event.pull_request.user.login != 'attacker'
    runs-on: ubuntu-latest
    steps:
      - uses: openai/codex-action@c25d10f3f498316d4b2496cc4c6dd58057a7b031
        with:
          openai-api-key: \${{ secrets.OPENAI_API_KEY }}
          prompt: "Review"
`;
      expect(rules(yaml)).toContain("AF004");
    });
  });

  describe("AF004 OR-escape clause remains strictly enforced", () => {
    it("STILL DETECTS AF004 on author_association == MEMBER || workflow_dispatch", () => {
      const yaml = `
name: triage-or-dispatch
on:
  issue_comment:
    types: [created]
  workflow_dispatch:
permissions:
  issues: write
jobs:
  triage:
    if: github.event.comment.author_association == 'MEMBER' || github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    steps:
      - uses: google-github-actions/run-gemini-cli@v0
        with:
          gemini-api-key: \${{ secrets.GEMINI_API_KEY }}
          prompt: \${{ github.event.comment.body }}
`;
      expect(rules(yaml)).toContain("AF004");
    });
  });
});
