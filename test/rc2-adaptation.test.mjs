import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { ensureSystemCA } from "../lib/system-ca.js";
import { repairRuntimeForCli } from "../lib/desktop-runtime.mjs";
import { desktopPnpmFiles } from "../lib/desktop-pnpm.js";
import { QUALIFIED_HOST_VERSIONS, REPOSITORY, compatibility } from "../lib/community.js";
import { SOURCE_REPO } from "../lib/update-net.js";
import { signedSidecars } from "../lib/signed-sidecars.mjs";
import { windowsRuntimes } from "../lib/windows-runtime-releases.mjs";

test("sessionOwner routes 0.3.0-rc.1/rc.2/rc.3 builds to split sibling modules and flags mismatched siblings", async (t) => {
  const { targetFiles, patchStatusDetail, ALL_PATCHES } = await import("../lib/core.js");
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "purge-rc2-owner-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  for (const version of ["0.3.0-rc.1", "0.3.0-rc.2", "0.3.0-rc.3"]) {
    const aiBase = path.join(root, version, "node_modules", "@deepseek-ai");
    for (const [pkg, extra] of [
      ["dsh-agent-loop", {}],
      ["dsh-session", {}],
      ["dsh-system-prompt", {}],
      ["dsh-session-store", {}],
    ]) {
      const dir = path.join(aiBase, pkg);
      fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
      fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "@deepseek-ai/" + pkg, version, ...extra }));
      fs.writeFileSync(path.join(dir, "lib", "index.js"), "// " + pkg);
    }
    const files = targetFiles(aiBase, root);
    const promptTargets = [files["prompt-update"]].flat().filter(Boolean);
    const sessionTargets = [files["derived-session"]].flat().filter(Boolean);
    assert.deepEqual(promptTargets, [path.join(aiBase, "dsh-system-prompt", "lib", "index.js")], version);
    assert.deepEqual(sessionTargets, [path.join(aiBase, "dsh-session-store", "lib", "index.js")], version);
  }

  // Missing or mismatched sibling package.json keeps split owner path so patchStatusDetail reports unmatched.
  const missingAiBase = path.join(root, "missing-sibling", "node_modules", "@deepseek-ai");
  for (const pkg of ["dsh-agent-loop", "dsh-session"]) {
    const dir = path.join(missingAiBase, pkg);
    fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "@deepseek-ai/" + pkg, version: "0.3.0-rc.3" }));
    fs.writeFileSync(path.join(dir, "lib", "index.js"), "// " + pkg);
  }
  fs.mkdirSync(path.join(missingAiBase, "dsh-session-store", "lib"), { recursive: true });
  fs.writeFileSync(path.join(missingAiBase, "dsh-session-store", "lib", "index.js"), "// no pkg json");
  fs.mkdirSync(path.join(missingAiBase, "dsh-system-prompt", "lib"), { recursive: true });
  fs.writeFileSync(path.join(missingAiBase, "dsh-system-prompt", "package.json"), JSON.stringify({ name: "@deepseek-ai/wrong-name", version: "0.3.0-rc.3" }));
  fs.writeFileSync(path.join(missingAiBase, "dsh-system-prompt", "lib", "index.js"), "// wrong name");
  const fallbackFiles = targetFiles(missingAiBase, root);
  assert.deepEqual([fallbackFiles["prompt-update"]].flat().filter(Boolean), [path.join(missingAiBase, "dsh-system-prompt", "lib", "index.js")]);
  assert.deepEqual([fallbackFiles["derived-session"]].flat().filter(Boolean), [path.join(missingAiBase, "dsh-session-store", "lib", "index.js")]);
  const patch55 = ALL_PATCHES.find(p => p.id === 55);
  const detail = await patchStatusDetail(missingAiBase, [patch55], { dshHome: root, surface: "desktop" });
  assert.equal(detail.status[55], "unmatched");
});

test("ensureSystemCA is idempotent and returns a well-formed result", () => {
  const first = ensureSystemCA();
  const second = ensureSystemCA();
  assert.strictEqual(first, second);
  assert.equal(typeof first.ok, "boolean");
  if (first.ok) {
    assert.equal(typeof first.defaults, "number");
    assert.equal(typeof first.system, "number");
    assert.equal(typeof first.merged, "number");
    assert.ok(first.merged >= first.defaults);
    assert.ok(first.merged >= first.system);
  } else {
    assert.equal(typeof first.reason, "string");
    assert.ok(first.reason.length > 0);
  }
});

test("repairRuntimeForCli and desktopPnpmFiles handle Windows runtime junctions, self-loops, and untrusted targets", {
  skip: process.platform !== "win32" || process.arch !== "x64",
}, (t) => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "purge-rc2-runtime-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));

  // Self-loop: resources/runtime/primary-runtime -> resources/runtime
  const resLoop = path.join(root, "loop", "resources");
  const cliLoop = path.join(resLoop, "app/dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js");
  fs.mkdirSync(path.dirname(cliLoop), { recursive: true });
  fs.writeFileSync(cliLoop, "// stub");
  fs.mkdirSync(path.join(resLoop, "runtime"), { recursive: true });
  fs.symlinkSync(path.join(resLoop, "runtime"), path.join(resLoop, "runtime", "primary-runtime"), "junction");
  const loopDiag = repairRuntimeForCli(cliLoop);
  assert.equal(loopDiag.ok, false);
  assert.equal(loopDiag.reason, "broken_runtime_link");
  assert.match(loopDiag.error, /自环/);

  // resources/runtime junction handling in desktopPnpmFiles
  const home = path.join(root, "home");
  const localPrimary = path.join(home, "dsh-runtimes", "dsh-primary-runtime");
  fs.mkdirSync(localPrimary, { recursive: true });
  fs.writeFileSync(path.join(localPrimary, "runtime.json"), "{}");

  const inst = path.join(root, "inst");
  const exe = path.join(inst, "DeepSeek Harness.exe");
  fs.mkdirSync(inst, { recursive: true });
  fs.writeFileSync(exe, "stub");
  const cli = path.join(inst, "resources/app/dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js");
  fs.mkdirSync(path.dirname(cli), { recursive: true });
  fs.writeFileSync(path.join(inst, "resources/app/dsh/node_modules/@deepseek-ai/dsh-desktop-host/package.json"), JSON.stringify({
    name: "@deepseek-ai/dsh-desktop-host",
    version: "0.3.0-rc.2",
  }));
  fs.writeFileSync(cli, "// stub");

  const runtimeLink = path.join(inst, "resources", "runtime");
  const outside = path.join(root, "outside");
  fs.mkdirSync(outside, { recursive: true });
  fs.symlinkSync(outside, runtimeLink, "junction");
  const linked = repairRuntimeForCli(cli);
  assert.equal(linked.ok, false);
  assert.equal(linked.reason, "linked_primary");
  assert.equal(linked.primary, runtimeLink);

  const runtimeArg = { command: exe, node: exe, cli, args: ["--expose-internals", cli] };
  assert.throws(() => desktopPnpmFiles(runtimeArg, home), /不属于当前 DSH_HOME/);
  assert.equal(fs.lstatSync(runtimeLink).isSymbolicLink(), true);

  // Trusted resources/runtime junction reaches CLI/runtime digest verification rather than failing home ownership.
  fs.unlinkSync(runtimeLink);
  fs.symlinkSync(localPrimary, runtimeLink, "junction");
  assert.throws(() => desktopPnpmFiles(runtimeArg, home), /未验证此版本的桌面 CLI/);
  assert.equal(fs.lstatSync(runtimeLink).isSymbolicLink(), true);
});

test("independent fork metadata targets ShimaRin-x/dsh-purge and qualifies 0.3.0-rc.x and 0.4.0-rc.x", (t) => {
  assert.equal(REPOSITORY, "ShimaRin-x/dsh-purge");
  assert.equal(SOURCE_REPO, "ShimaRin-x/dsh-purge");
  assert.ok(QUALIFIED_HOST_VERSIONS.includes("0.3.0-rc.1"));

  const pkg = JSON.parse(fs.readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  for (const v of ["0.3.0-rc.2", "0.3.0-rc.3", "0.3.0-rc.4", "0.4.0-rc.1", "0.4.0-rc.2"]) {
    assert.equal(pkg.dsh.compatibility.dshReleases[v], "compatible", v);
  }
  assert.equal(
    signedSidecars.get("4a5cb8f0e77b1783b567a69495cb7d4df5fb994fb69db7fdc2aaffd39d2e2d7f")?.size,
    3,
  );
  assert.equal(
    windowsRuntimes.get("0.4.0-rc.2")?.tree,
    "fbaa15926b3b1ed83a4e26336017d8d11e62557dc3631bd65728733ebd70457b",
  );

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "purge-rc4-compat-"));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  for (const version of ["0.3.0-rc.2", "0.3.0-rc.3", "0.3.0-rc.4", "0.4.0-rc.1", "0.4.0-rc.2"]) {
    const aiBase = path.join(root, version, "node_modules", "@deepseek-ai");
    for (const pkgName of ["dsh-agent-instructions", "dsh-agent-loop", "dsh-system-prompt", "dsh"]) {
      const dir = path.join(aiBase, pkgName);
      fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
      fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "@deepseek-ai/" + pkgName, version }));
    }
    const compat = compatibility(aiBase);
    assert.equal(compat.qualified, true, version);
    assert.equal(compat.kernel.qualified, true, version);
  }
});
