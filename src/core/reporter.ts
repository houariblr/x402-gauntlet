import { mkdir, writeFile } from "node:fs/promises";
import path from "node:path";

import type { Result, RunReport } from "./types.js";

export function toJson(report: RunReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

const cell = (s: string): string => s.replace(/\|/g, "\\|").replace(/\s*\n\s*/g, " ");

/** A code fence longer than any backtick run inside `text`, so evidence cannot break out of it. */
function fence(text: string): string {
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((m) => m.length));
  return "`".repeat(Math.max(3, longest + 1));
}

function details(r: Result): string {
  const lines = [`### ${r.attackId} — ${r.verdict}`, "", r.summary, ""];
  lines.push(`- Severity: ${r.severity}`, `- Category: ${r.category}`, `- Duration: ${r.durationMs} ms`);
  if (r.error) lines.push(`- Error: ${r.error.name}: ${r.error.message}`);
  for (const e of r.evidence) {
    const body = JSON.stringify(e.data, null, 2) ?? "null";
    const f = fence(body);
    lines.push("", `**${e.label}**`, "", `${f}json`, body, f);
  }
  return lines.join("\n");
}

export function toMarkdown(report: RunReport): string {
  const s = report.summary;
  const out: string[] = [
    `# x402-gauntlet report: ${report.target.name}`,
    "",
    `- Target: \`${report.target.baseUrl}${report.target.resourcePath}\``,
    ...(report.target.network ? [`- Network: ${report.target.network}`] : []),
    `- Run: \`${report.runId}\` (tool v${report.toolVersion})`,
    `- Started: ${report.startedAt}`,
    `- Finished: ${report.finishedAt}`,
    "",
    ...(report.notes && report.notes.length > 0
      ? ["## How to read this report", "", ...report.notes.map((n) => `- ${n}`), ""]
      : []),
    "## Summary",
    "",
    "| Vulnerable | Resilient | Inconclusive | Skipped | Error | Total |",
    "| ---: | ---: | ---: | ---: | ---: | ---: |",
    `| ${s.vulnerable} | ${s.resilient} | ${s.inconclusive} | ${s.skipped} | ${s.error} | ${s.total} |`,
    "",
    "## Results",
    "",
    "| Attack | Severity | Verdict | Summary | ms |",
    "| --- | --- | --- | --- | ---: |",
    ...report.results.map(
      (r) =>
        `| \`${r.attackId}\` | ${r.severity} | **${r.verdict}** | ${cell(r.summary)} | ${r.durationMs} |`,
    ),
  ];

  // Evidence for everything that is not a clean pass, so a reader can verify each finding.
  const notable = report.results.filter((r) => r.verdict !== "resilient");
  if (notable.length > 0) {
    out.push("", "## Details", "", notable.map(details).join("\n\n"));
  }
  return `${out.join("\n")}\n`;
}

export interface WrittenReports {
  readonly json?: string;
  readonly markdown?: string;
}

export async function writeReports(
  report: RunReport,
  dir: string,
  formats: readonly ("json" | "md")[] = ["json", "md"],
): Promise<WrittenReports> {
  await mkdir(dir, { recursive: true });
  const stem = `${report.startedAt.replace(/[:.]/g, "-")}-${report.runId.slice(0, 8)}`;
  const written: { json?: string; markdown?: string } = {};
  if (formats.includes("json")) {
    written.json = path.join(dir, `${stem}.json`);
    await writeFile(written.json, toJson(report));
  }
  if (formats.includes("md")) {
    written.markdown = path.join(dir, `${stem}.md`);
    await writeFile(written.markdown, toMarkdown(report));
  }
  return written;
}
