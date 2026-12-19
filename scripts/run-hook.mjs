#!/usr/bin/env node
"use strict";

import { spawnSync } from "node:child_process";
import fs from "node:fs";

const args = process.argv.slice(2);
let format = "claude";
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--format" && args[i + 1]) {
    format = args[i + 1].toLowerCase();
    i++;
  }
}

const stdinData = fs.readFileSync(0);
const hookArgs = ["hook", "--hook-mode", "--format", format];

function emitFailClosed(reason) {
  if (format === "antigravity" || format === "agy" || format === "agent-plugins") {
    process.stdout.write(JSON.stringify({ decision: "deny", reason }) + "\n");
    process.exit(0);
  }
  if (format === "cursor") {
    process.stdout.write(
      JSON.stringify({ permission: "deny", user_message: reason, agent_message: reason }) + "\n"
    );
    process.exit(2);
  }
  process.stderr.write(reason + "\n");
  process.exit(2);
}

function tryRun(cmd, cmdArgs) {
  return spawnSync(cmd, cmdArgs, {
    input: stdinData,
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });
}

let res = tryRun("proofvouch", hookArgs);
if (res.error && res.error.code === "ENOENT") {
  const npxCmd = process.platform === "win32" ? "npx.cmd" : "npx";
  res = tryRun(npxCmd, ["-y", "proofvouch", ...hookArgs]);
}

if (res.error) {
  emitFailClosed(
    `BLOCKED [proofvouch]: failed to execute proofvouch (${res.error.message}). Install via 'brew install apebrahimi/tap/proofvouch' or 'cargo install proofvouch'.`
  );
}

const isAntigravity =
  format === "antigravity" || format === "agy" || format === "agent-plugins";
if (isAntigravity) {
  const outText = res.stdout ? res.stdout.toString("utf8").trim() : "";
  if (res.status !== 0 || !outText.startsWith("{")) {
    const errText = res.stderr ? res.stderr.toString("utf8").trim().slice(0, 400) : "";
    emitFailClosed(
      `BLOCKED [proofvouch]: hook execution failed (exit ${res.status ?? "unknown"})${errText ? `: ${errText}` : ""}. Install via 'brew install apebrahimi/tap/proofvouch' or 'cargo install proofvouch'.`
    );
  }
}

if (res.stdout && res.stdout.length > 0) {
  process.stdout.write(res.stdout);
}
if (res.stderr && res.stderr.length > 0) {
  process.stderr.write(res.stderr);
}
process.exit(typeof res.status === "number" ? res.status : 2);
