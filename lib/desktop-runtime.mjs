import { atomicWriteSync } from "./atomic-writers.js";
import { assertNoLinkedDescendants } from "./path-boundary.js";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { diskFs, hostFs as fs } from "./extract-asar.js";

export const PNPM_ENTRY = "primary-runtime/dependencies/pnpm/bin/pnpm.mjs";

export function findPnpmEntry(runtime) {
  if (!runtime) return null;
  const cands = [PNPM_ENTRY, path.join(process.arch, PNPM_ENTRY)];
  return cands.find((c) => {
    try { return fs.statSync(path.join(runtime, c)).isFile(); }
    catch (error) {
      if (error.code === "ENOENT" || error.code === "ENOTDIR") return false;
      throw error;
    }
  }) || null;
}

function missingRuntime(runtime, expected) {
  const stat = fs.statSync(runtime, { throwIfNoEntry: false });
  let inventory = "absent";
  if (stat?.isDirectory()) inventory = fs.readdirSync(runtime).length ? "incomplete" : "empty";
  else if (stat) inventory = "not_directory";
  else if (fs.lstatSync(runtime, { throwIfNoEntry: false })?.isSymbolicLink()) inventory = "broken_link";
  return {
    ok: false, reason: "missing_runtime", inventory,
    error: `Official pnpm entry missing under: ${runtime} (runtime: ${inventory}; expected ${expected}). Verify the official installer for this host version and architecture.`,
  };
}

// On same-path Windows upgrades the installer renames the old tree and then
// removes it. A junction left in that tree still targets the NEW installation.
// Change only the unpacked CLI's support path. Never touch the signed archive.
const desktopCli = "dsh/node_modules/@deepseek-ai/dsh-desktop-host/lib/cli.js";
const originalCall = 'await runDesktopCli(join(dirname(runtimeArchivePath(runtimeDir) ?? runtimeDir), "runtime"));';
function siblingCall(arch) {
  return 'await runDesktopCli(join(dirname(dirname(runtimeDir)), "runtime"' + (arch ? ', "' + process.arch + '"' : '') + '));';
}

function legacyRuntimeLinks(resources) {
  const paths = [];
  for (const name of fs.readdirSync(resources)) {
    if (!/^app(?:\.dshpurge-prev(?:-[a-f0-9-]{36})?)?$/i.test(name)) continue;
    const dir = assertNoLinkedDescendants(resources, path.join(resources, name), fs);
    for (const entry of fs.readdirSync(dir)) {
      if (!/^runtime(?:\.dshpurge-(?:link|failed)-[a-f0-9-]{36}\.bak)?$/i.test(entry)) continue;
      const file = path.join(dir, entry);
      if (fs.lstatSync(file).isSymbolicLink()) paths.push(file);
    }
  }
  return paths;
}

function migrateWindowsRuntime(resources, runtime, entry) {
  const app = path.join(resources, "app"), link = path.join(app, "runtime");
  const cli = path.join(app, desktopCli);
  let before, after, published = false;
  const removed = [];
  try {
    assertNoLinkedDescendants(resources, path.join(runtime, entry), fs);
    const links = legacyRuntimeLinks(resources);
    const validate = file => {
      assertNoLinkedDescendants(resources, path.dirname(file), fs);
      const dest = diskFs().readlinkSync(file);
      const matches = [runtime, path.join(runtime, process.arch)].some(expected =>
        path.isAbsolute(dest) && !path.relative(expected, dest) &&
        !path.relative(fs.realpathSync(expected), fs.realpathSync(file)));
      if (!matches) throw Error("保留未识别的 runtime 链接，请先核对 " + file + " → " + dest);
    };
    for (const file of links) validate(file);
    const current = fs.lstatSync(link, {throwIfNoEntry: false});
    const directory = current && !current.isSymbolicLink();
    if (directory) {
      assertNoLinkedDescendants(app, path.join(link, PNPM_ENTRY), fs);
      if (!current.isDirectory() || !fs.statSync(path.join(link, PNPM_ENTRY), {throwIfNoEntry:false})?.isFile()) {
        throw Error("Existing app/runtime is incomplete and was retained: " + link);
      }
    } else {
      assertNoLinkedDescendants(resources, cli, fs);
      before = fs.readFileSync(cli, "utf8");
      const call = siblingCall(entry !== PNPM_ENTRY);
      const lines = before.split(/(?<=\n)/);
      const hits = lines.filter(line => [originalCall, siblingCall(false), siblingCall(true)].includes(line.trim()));
      if (hits.length !== 1 || !before.includes('const runtimeDir = resolve(import.meta.dirname, "../../../..");')) {
        throw Error("无法唯一识别桌面 CLI 的 runtime 路径，已保留原文件 " + cli);
      }
      after = before.replace(hits[0], hits[0].replace(hits[0].trim(), call));
      if (after !== before) {
        atomicWriteSync(cli, after, "utf8", {durable:true, beforeRename() {
          assertNoLinkedDescendants(resources, cli, fs);
          if (fs.readFileSync(cli, "utf8") !== before) throw Error("Desktop CLI changed during repair: " + cli);
        }});
        published = true;
        if (fs.readFileSync(cli, "utf8") !== after) throw Error("Desktop CLI verification failed: " + cli);
      }
    }
    // Remove the live link last. Only unlink the verified link itself. Backups
    // of old junctions inside the installation would have the same hazard.
    for (const file of links.sort((a,b) => Number(a === link) - Number(b === link))) {
      validate(file);
      fs.unlinkSync(file);
      removed.push(file);
    }
    return {ok:true, type:directory ? "directory" : "sibling_runtime", already:!published && !removed.length, removed};
  } catch (error) {
    const result = {ok:false, reason:"runtime_conflict", error:error.message, removed};
    if (error.code) result.code = error.code;
    if (published) {
      try {
        atomicWriteSync(cli, before, "utf8", {durable:true, beforeRename() {
          assertNoLinkedDescendants(resources, cli, fs);
          if (fs.readFileSync(cli, "utf8") !== after) throw Error("CLI changed, refusing rollback: " + cli);
        }});
        if (fs.readFileSync(cli, "utf8") !== before) throw Error("CLI rollback verification failed: " + cli);
        result.rollback = {ok:true, restored:"cli"};
      } catch (rollback) {
        result.reason = "rollback_failed";
        result.rollback = {ok:false, error:rollback.message};
        result.error += "；CLI 回滚失败 " + rollback.message;
      }
    }
    return result;
  }
}

export function prepareWindowsUpgrade(resources) {
  if (!legacyRuntimeLinks(resources).length) return;
  const repair = ensureAppRuntimeLink(resources, "win32");
  if (!repair.ok || legacyRuntimeLinks(resources).length) {
    throw Error("已阻止升级，旧 runtime 联接可能清空新版文件。请先重新应用并核对结果。" + (repair.error || resources));
  }
}

/** Preserve broken links; never delete a runtime directory or its contents. */
export function ensureAppRuntimeLink(resources, platform = process.platform) {
  const app = path.join(resources, "app"), runtime = path.join(resources, "runtime");
  const link = path.join(app, "runtime");
  const appStat = fs.statSync(app, { throwIfNoEntry: false });
  if (!appStat?.isDirectory()) {
    return { ok: false, reason: "missing_app", error: `Unpacked app directory missing or invalid: ${app}` };
  }
  const pnpmEntry = findPnpmEntry(runtime);
  if (!pnpmEntry) return missingRuntime(runtime, [PNPM_ENTRY, path.join(process.arch, PNPM_ENTRY)].join(" or "));
  if (platform === "win32") return migrateWindowsRuntime(resources, runtime, pnpmEntry);
  // Desktop CLI consumes app/runtime/primary-runtime. Select the architecture
  // root, not a root that merely contains an architecture subdirectory.
  const target = pnpmEntry === PNPM_ENTRY ? runtime : path.join(runtime, process.arch);
  let previous;
  try { previous = fs.lstatSync(link); } catch (error) { if (error.code !== "ENOENT") throw error; }
  if (previous && !previous.isSymbolicLink()) {
    return fs.existsSync(path.join(link, PNPM_ENTRY)) && fs.statSync(path.join(link, PNPM_ENTRY)).isFile()
      ? { ok: true, already: true, type: "directory" }
      : { ok: false, reason: "runtime_conflict", error: "Existing app/runtime is incomplete and was retained." };
  }
  const canonical = file => {
    const resolved = path.normalize(fs.realpathSync(file));
    return resolved;
  };
  let migration = null;
  if (previous) {
    let previousTarget;
    try { previousTarget = canonical(link); }
    catch (error) {
      if (error.code !== "ENOENT") throw error;
      // Only failure to resolve the old link proves it is dangling.
    }
    if (previousTarget !== undefined) {
      if (previousTarget === canonical(target)) return { ok: true, already: true };
      if (previousTarget === canonical(runtime) && target !== runtime) {
        // Only migrate the known same-install container link. Resolve both the
        // architecture root and loader before touching it; external targets
        // and other live links remain conflicts, even if they contain pnpm.
        const within = (root, file) => {
          const rel = path.relative(root, file);
          return rel !== "" && rel !== ".." && !rel.startsWith(".." + path.sep) && !path.isAbsolute(rel);
        };
        if (!within(canonical(runtime), canonical(target)) || !within(canonical(target), canonical(path.join(target, PNPM_ENTRY)))) {
          return { ok: false, reason: "runtime_conflict", error: "Architecture runtime or loader resolves outside this installation; existing link retained." };
        }
        migration = "architecture_container";
      }
      // The old target may have a different layout. Never replace a live link
      // merely because it does not have the new target's relative entry path.
      if (!migration) return { ok: false, reason: "runtime_conflict", error: "A different existing app/runtime link was retained." };
    }
  }
  const backup = previous ? `${link}.dshpurge-link-${randomUUID()}.bak` : "";
  if (backup) {
    try { fs.renameSync(link, backup); }
    catch (error) {
      return { ok: false, reason: "backup_failed", error: String(error.message || error), code: error.code, originalRetained: true };
    }
  }
  try {
    fs.symlinkSync(path.relative(app, target), link, "dir");
    if (canonical(link) !== canonical(target) || !fs.statSync(path.join(link, PNPM_ENTRY)).isFile()) throw Error("Runtime link verification failed.");
    return { ok: true, created: true, type: "dir", ...(backup ? { backup } : {}), ...(migration ? { migration } : {}) };
  } catch (error) {
    // Never recursively remove a link, especially a Windows junction. Move
    // any candidate aside before restoring the original link.
    let failedLink = "", rollbackError = "", restored = false;
    try {
      let candidate;
      try { candidate = fs.lstatSync(link); } catch (inspectError) { if (inspectError.code !== "ENOENT") throw inspectError; }
      if (candidate) {
        if (!candidate.isSymbolicLink()) throw Error("Unexpected runtime directory appeared; retained for manual recovery.");
        failedLink = `${link}.dshpurge-failed-${randomUUID()}.bak`;
        fs.renameSync(link, failedLink);
      }
      if (backup) { fs.renameSync(backup, link); restored = true; }
    } catch (restoreError) { rollbackError = String(restoreError.message || restoreError); }
    return {
      ok: false, reason: rollbackError ? "rollback_failed" : "link_repair_failed",
      error: String(error.message || error), code: error.code,
      ...(backup ? { backup, rollback: { ok: restored, ...(rollbackError ? { error: rollbackError } : {}) } } : {}),
      ...(failedLink ? { failedLink } : {}),
      ...(!backup && rollbackError ? { rollback: { ok: false, error: rollbackError } } : {}),
    };
  }
}

export function repairRuntimeForCli(cli) {
  const match = String(cli).replaceAll("\\", "/").match(/^(.*\/resources)\/(app(?:\.asar(?:\.unpacked)?)?)\/dsh\/node_modules\/@deepseek-ai\/dsh-desktop-host\/lib\/cli\.js$/i);
  if (!match) return { ok: true, skipped: "not_unpacked_desktop" };
  const [, resources, layout] = match;
  // The official CLI recognizes only app.asar as an archive. Never repair
  // app/runtime on behalf of a CLI that won't read that link.
  const runtime = path.join(resources, layout.toLowerCase() === "app.asar.unpacked" ? layout : "", "runtime");
  // A manual junction (as in #404 / #428) must not turn an external copy into an
  // implicitly trusted bundled pnpm. Leave the user's link untouched.
  const primary = path.join(runtime, "primary-runtime");
  if (process.platform === "win32") {
    const linkedPath = fs.lstatSync(runtime, { throwIfNoEntry: false })?.isSymbolicLink()
      ? runtime
      : (fs.lstatSync(primary, { throwIfNoEntry: false })?.isSymbolicLink() ? primary : null);
    if (linkedPath) {
      let resolved;
      try {
        resolved = fs.realpathSync(linkedPath);
      } catch (error) {
        return {
          ok: false,
          reason: "broken_runtime_link",
          primary: linkedPath,
          code: error.code,
          error: `Desktop runtime 目录联接无效或存在自环（${error.code || error.message}），已保留原链接: ${linkedPath}`,
        };
      }
      const linkAbs = path.resolve(linkedPath);
      const within = (parent, child) => {
        const rel = path.relative(parent, child);
        return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
      };
      if (within(resolved, linkAbs) || within(linkAbs, resolved)) {
        return {
          ok: false,
          reason: "broken_runtime_link",
          primary: linkedPath,
          error: `Desktop runtime 目录联接存在自环，已保留原链接: ${linkedPath} -> ${resolved}`,
        };
      }
      return { ok: false, reason: "linked_primary", primary: linkedPath, error: "Desktop runtime 指向目录联接 " + linkedPath };
    }
  }
  if (layout.toLowerCase() === "app") return ensureAppRuntimeLink(resources);
  if (findPnpmEntry(runtime) !== PNPM_ENTRY) return missingRuntime(runtime, PNPM_ENTRY);
  return { ok: true, already: true };
}
