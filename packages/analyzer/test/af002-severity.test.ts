import { describe, expect, it } from "vitest";
import { scanWorkflow } from "../src/index.js";

const scan = (source: string) =>
  scanWorkflow({ path: ".github/workflows/af002-severity.yml", source }).findings.filter(
    (finding) => finding.ruleId === "AF002",
  );

const agentStep = `      - id: ai
        uses: openai/codex-action@v1
        with:
          prompt: Produce a command.
`;

const workflow = (steps: string) => `on: workflow_dispatch
permissions: {}
jobs:
  test:
    steps:
${agentStep}${steps}`;

describe("AF002 severity by shell interpolation channel", () => {
  it.each([
    ["unquoted", `      - run: echo \${{ steps.ai.outputs.final-message }}\n`],
    ["double-quoted", `      - run: echo "\${{ steps.ai.outputs.final-message }}"\n`],
    ["single-quoted", `      - run: |\n          echo '\${{ steps.ai.outputs.final-message }}'\n`],
  ])("keeps direct %s interpolation critical", (_name, step) => {
    const findings = scan(workflow(step));

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical" });
    expect(findings[0]?.explanation).toContain("even when quoted");
  });

  it("lowers an env-bound shell variable to high and explains the remaining risk", () => {
    const findings = scan(
      workflow(`      - env:
          RESULT: \${{ steps.ai.outputs.final-message }}
        run: echo "$RESULT"
`),
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "high" });
    expect(findings[0]?.explanation).toContain("avoids direct template expansion");
    expect(findings[0]?.explanation).toContain("untrusted model output");
  });

  it("lowers a file-mediated shell variable to high", () => {
    const source = workflow(`      - env:
          RESULT: \${{ steps.ai.outputs.final-message }}
        run: echo "RESULT=$RESULT" >> "$GITHUB_ENV"
      - run: echo "$RESULT"
`);
    const findings = scan(source);
    const consumerLine =
      source.split("\n").findIndex((line) => line.includes('run: echo "$RESULT"')) + 1;
    const consumer = findings.find((finding) => finding.range.start.line === consumerLine);

    expect(consumer).toMatchObject({ severity: "high" });
    expect(consumer?.explanation).toContain("avoids direct template expansion");
  });

  it("keeps a mixed env-bound and direct interpolation step critical", () => {
    const findings = scan(
      workflow(`      - env:
          RESULT: \${{ steps.ai.outputs.final-message }}
        run: |
          echo "$RESULT"
          echo "\${{ steps.ai.outputs.final-message }}"
`),
    );

    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ severity: "critical" });
    expect(findings[0]?.explanation).toContain("even when quoted");
  });
});
