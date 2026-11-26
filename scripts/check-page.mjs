// The inline script in policy.html is NOT validated by Vite: a single stray
// paren shipped a blank panel twice. This extracts it and asks node to parse.
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const file = process.argv[2] || "ui/public/policy.html";
const html = readFileSync(file, "utf8");
const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)].map((m) => m[1]);
if (scripts.length === 0) {
  console.error(`check-page: no inline <script> found in ${file}`);
  process.exit(1);
}
const dir = mkdtempSync(join(tmpdir(), "sv-page-"));
for (const [i, code] of scripts.entries()) {
  const path = join(dir, `inline-${i}.js`);
  writeFileSync(path, code);
  try {
    execFileSync(process.execPath, ["--check", path], { stdio: "pipe" });
  } catch (e) {
    console.error(`check-page: ${file} inline script #${i} does not parse`);
    console.error(String(e.stderr || e.message).split("\n").slice(0, 6).join("\n"));
    process.exit(1);
  }
}
const oldChoice = /smartSelect\s*\(\s*\[\s*"auto"\s*,\s*"v4"\s*,\s*"v6"\s*,\s*"tunnel"\s*\]/g;
if ((html.match(oldChoice) || []).length !== 0) {
  console.error(`check-page: ${file} must not offer the auto/force exit dropdown`);
  process.exit(1);
}
for (const banned of ["sm-state", "sm-mode", "sm-manual", "sm-choice"]) {
  if (html.includes(banned)) {
    console.error(`check-page: ${file} must not contain "${banned}"`);
    process.exit(1);
  }
}
const exitCb = /className="sm-exit-cb"/g;
if ((html.match(exitCb) || []).length < 2) {
  console.error(`check-page: ${file} must build the two family and the tunnel exit checkboxes`);
  process.exit(1);
}
if (!/exits:\{families:\["v4","v6"\],tunnel:false\}/.test(html)) {
  console.error(`check-page: ${file} must default new rows to IPv4+IPv6 with tunnel off`);
  process.exit(1);
}
if (!/至少选择 IPv4、IPv6 或隧道/.test(html)) {
  console.error(`check-page: ${file} must refuse saving a row with no exit selected`);
  process.exit(1);
}
if (!/force_v4:\["直连 v4"/.test(html) || !/force_v6:\["直连 v6"/.test(html)) {
  console.error(`check-page: ${file} must label direct states as 直连 / 直连 v4 / 直连 v6`);
  process.exit(1);
}
if (!/id="ver"/.test(html) || !/getElementById\("ver"\)/.test(html)) {
  console.error(`check-page: ${file} must render the product version from /api/state`);
  process.exit(1);
}
console.log(`check-page: ${scripts.length} inline script(s) parse in ${file}`);
