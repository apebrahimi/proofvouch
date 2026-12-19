#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const https = require("https");
const os = require("os");
const path = require("path");
const { spawnSync } = require("child_process");

const VERSION = require("../package.json").version;
const REPO = "apebrahimi/proofvouch";

function platformAsset() {
  const platform = process.platform;
  const arch = process.arch;
  const osMap = { darwin: "darwin", linux: "linux", win32: "windows" };
  const osName = osMap[platform];
  let archName = arch === "x64" ? "amd64" : arch === "arm64" ? "arm64" : null;
  if (platform === "win32" && archName === "arm64") {
    // Windows ARM64 executes x64 native binaries cleanly via OS emulation
    archName = "amd64";
  }
  if (!osName || !archName) {
    throw new Error(`Unsupported platform: ${platform}/${arch}`);
  }
  const ext = platform === "win32" ? ".exe" : "";
  return {
    name: `proofvouch-${osName}-${archName}${ext}`,
    ext,
  };
}

function download(url, redirects = 5) {
  return new Promise((resolve, reject) => {
    if (redirects <= 0) return reject(new Error("Too many redirects"));
    https
      .get(url, { headers: { "User-Agent": `proofvouch-npm/${VERSION}` } }, (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          return resolve(download(res.headers.location, redirects - 1));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => resolve(Buffer.concat(chunks)));
      })
      .on("error", reject);
  });
}

async function ensureBinary() {
  if (process.env.PROOFVOUCH_BINARY && fs.existsSync(process.env.PROOFVOUCH_BINARY)) {
    return process.env.PROOFVOUCH_BINARY;
  }
  const { name, ext } = platformAsset();
  const cacheDir = path.join(os.homedir(), ".cache", "proofvouch", "bin", VERSION);
  const binPath = path.join(cacheDir, `proofvouch${ext}`);
  if (fs.existsSync(binPath)) {
    return binPath;
  }

  fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const base = `https://github.com/${REPO}/releases/download/v${VERSION}`;
  const checksumsRaw = (await download(`${base}/checksums.txt`)).toString("utf8");
  const expectedLine = checksumsRaw
    .split(/\r?\n/)
    .find((l) => l.trim().endsWith(` ${name}`) || l.trim().endsWith(`  ${name}`));
  if (!expectedLine) {
    throw new Error(`Checksum entry not found for ${name}`);
  }
  const expectedSha = expectedLine.trim().split(/\s+/)[0].toLowerCase();
  const binBuf = await download(`${base}/${name}`);
  const actualSha = crypto.createHash("sha256").update(binBuf).digest("hex");
  if (actualSha !== expectedSha) {
    throw new Error(`SHA-256 mismatch for ${name}: expected ${expectedSha}, got ${actualSha}`);
  }

  const tmpPath = `${binPath}.tmp-${process.pid}`;
  fs.writeFileSync(tmpPath, binBuf, { mode: 0o755 });
  fs.renameSync(tmpPath, binPath);
  return binPath;
}

ensureBinary()
  .then((bin) => {
    const res = spawnSync(bin, process.argv.slice(2), { stdio: "inherit" });
    if (res.error) {
      console.error(`proofvouch launcher error: ${res.error.message}`);
      process.exit(2);
    }
    process.exit(res.status === null ? 2 : res.status);
  })
  .catch((err) => {
    console.error(`proofvouch bootstrap failed: ${err.message}`);
    process.exit(2);
  });
