/** Standalone runner: `tsx fixtures/vulnerable-server/main.ts [vulnerable|fixed] [port]` */
import { startFixtureServer, type FixtureMode } from "./server.js";

const mode = (process.argv[2] ?? "vulnerable") as FixtureMode;
if (mode !== "vulnerable" && mode !== "fixed") {
  console.error(`mode must be "vulnerable" or "fixed", got "${mode}"`);
  process.exit(2);
}
const port = Number(process.argv[3] ?? 4021);

const server = await startFixtureServer({ mode, port });
console.error(`fixture (${mode}) listening on ${server.baseUrl}${server.resourcePath}`);
