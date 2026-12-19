/**
 * Lab server entry point.
 *
 * Runs the deliberately vulnerable lab endpoints. Before it binds anything, it
 * consults `evaluateBind`, which refuses non-loopback addresses unless the
 * operator explicitly acknowledges the exposure.
 *
 * Start with:  npm start
 */

import { createServer } from "node:http";
import { evaluateBind, exposureWarning } from "./config.ts";
import type { BindDecision } from "./config.ts";
import { handleRequest } from "./router.ts";

function main(): void {
  let decision: BindDecision;
  try {
    decision = evaluateBind();
  } catch (error: unknown) {
    // e.g. a malformed PORT: one clear line, non-zero exit, no stack trace.
    const message = error instanceof Error ? error.message : String(error);
    console.error(`\n[lab-server] STARTUP REFUSED\n\n${message}\n`);
    process.exitCode = 1;
    return;
  }

  if (!decision.allowed) {
    // Exit non-zero rather than starting in a degraded state. A refusal must
    // never be something you can scroll past.
    console.error(`\n[lab-server] STARTUP REFUSED\n\n${decision.reason}\n`);
    process.exitCode = 1;
    return;
  }

  const warning = exposureWarning(decision.host);
  if (warning !== "") {
    console.warn(warning);
  }

  const server = createServer((req, res) => {
    void handleRequest(req, res);
  });

  server.on("error", (error: NodeJS.ErrnoException) => {
    // e.g. EADDRINUSE when the port is taken: explain, exit non-zero.
    console.error(
      `[lab-server] could not listen on ${decision.host}:${decision.port}: ` +
        `${error.code ?? error.message}`,
    );
    process.exitCode = 1;
  });

  server.listen(decision.port, decision.host, () => {
    console.log(`[lab-server] listening on http://${decision.host}:${decision.port}`);
    console.log("[lab-server] these endpoints are intentionally vulnerable");
    console.log("[lab-server] press Ctrl+C to stop");
  });

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\n[lab-server] ${signal} received, closing`);
    server.close(() => process.exit(0));
    // A keep-alive connection must not hang shutdown forever.
    setTimeout(() => {
      server.closeAllConnections();
      process.exit(0);
    }, 5000).unref();
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main();