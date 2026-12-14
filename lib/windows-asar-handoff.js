// Windows cannot replace an archive held by Electron. Never exit/kill the host
// on a timer: keep a verifiable helper waiting for the user's full quit.
import os from "node:os";
import path from "node:path";
import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { hostFs as fs } from "./extract-asar.js";

// Capture the Win32 error inside the same managed call as IsProcessInJob.
export const WINDOWS_JOB_QUERY_PS1 = String.raw`Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class PurgeJob {
  [DllImport("kernel32.dll", SetLastError=true)]
  private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
  public static bool Membership(IntPtr process) {
    bool member;
    if (IsProcessInJob(process, IntPtr.Zero, out member)) return member;
    int code = Marshal.GetLastWin32Error();
    throw new Win32Exception(code, "Cannot determine handoff launcher job membership: IsProcessInJob win32_code=" + code);
  }
}
'@`;

export const WINDOWS_ASAR_HANDOFF_PS1 = String.raw`param(
  [Parameter(Mandatory=$true)][string]$ExePath,
  [Parameter(Mandatory=$true)][string]$AsarPath,
  [Parameter(Mandatory=$true)][string]$StatePath,
  [Parameter(Mandatory=$true)][string]$Token,
  [int]$TimeoutSeconds=1800,
  [int]$PollMilliseconds=500
)
$ErrorActionPreference = 'Stop'
$lock = $AsarPath + '.rename-pending'
$log = $StatePath + '.log'
$backup = $AsarPath + '.purge-' + $Token + '.bak'
function Archive-Hash([string]$file) {
  # Do not depend on Get-FileHash module autoloading: a PowerShell 7 parent can
  # leave Windows PowerShell 5.1 with a different PSModulePath.
  $stream = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
  finally { $sha.Dispose(); $stream.Dispose() }
}
function Failure-Info($record) {
  $ex = $record.Exception
  while ($ex.InnerException) { $ex = $ex.InnerException }
  $hresult = [int]$ex.HResult
  # Only HRESULT_FROM_WIN32 values have a meaningful low-word Win32 code.
  $code = if (($hresult -band -65536) -eq -2147024896) { $hresult -band 65535 } else { $null }
  return @{ win32_code=$code; hresult=$hresult; type=$ex.GetType().FullName }
}
# Rename one fully written file within the state directory. ReplaceFileW (used
# by File.Replace) can briefly expose a missing name to concurrent open calls.
function Initialize-StateWriter {
  Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
namespace Purge {
  public static class HandoffState {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", ExactSpelling=true, SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle file, int infoClass, byte[] info, uint size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool MoveFileExW(string source, string destination, uint flags);

    // FILE_RENAME_INFO has a pointer-sized, aligned RootDirectory followed by
    // a DWORD byte count and the variable-length UTF-16 name.
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    struct RenameInfo { public uint Flags; public IntPtr RootDirectory; public uint NameBytes; public char Name; }

    public static void Publish(string staged, string destination) {
      byte[] name = Encoding.Unicode.GetBytes(Path.GetFullPath(destination));
      int nameAt = Marshal.OffsetOf(typeof(RenameInfo), "Name").ToInt32();
      byte[] info = new byte[Math.Max(Marshal.SizeOf(typeof(RenameInfo)), nameAt + name.Length)];
      // REPLACE_IF_EXISTS | POSIX_SEMANTICS: existing delete-sharing readers
      // finish reading the old file; new opens see the new one.
      Buffer.BlockCopy(BitConverter.GetBytes(3), 0, info, 0, sizeof(int));
      Buffer.BlockCopy(BitConverter.GetBytes(name.Length), 0, info, nameAt - sizeof(int), sizeof(int));
      Buffer.BlockCopy(name, 0, info, nameAt, name.Length);
      using (var file = CreateFileW(staged, 0x10000 /* DELETE */, 7, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero)) {
        if (file.IsInvalid) Marshal.ThrowExceptionForHR(Marshal.GetHRForLastWin32Error());
        if (SetFileInformationByHandle(file, 22 /* FileRenameInfoEx */, info, (uint)info.Length)) return;
        int error = Marshal.GetLastWin32Error();
        // Older Windows or filesystems may not implement FileRenameInfoEx.
        if (error != 1 && error != 50 && error != 87)
          Marshal.ThrowExceptionForHR(unchecked((int)0x80070000) | error);
      }
      if (!MoveFileExW(staged, destination, 1 /* MOVEFILE_REPLACE_EXISTING */))
        Marshal.ThrowExceptionForHR(Marshal.GetHRForLastWin32Error());
    }
  }
}
'@
}
function Save-State([string]$phase, [string]$detail='', $failure=$null) {
  $state = @{ token=$Token; pid=$PID; phase=$phase; updated_at=[DateTime]::UtcNow.ToString('o'); detail=$detail; backup=$backup; archive_sha256=$expectedHash; error=$failure }
  $tmp = $StatePath + '.' + $Token + '.' + [Guid]::NewGuid().ToString('N') + '.tmp'
  $timer = [Diagnostics.Stopwatch]::StartNew()
  try {
    $encoding = [Text.UTF8Encoding]::new($false)
    $bytes = $encoding.GetBytes(($state | ConvertTo-Json -Compress))
    $staged = $false
    while ($true) {
      $exists = [IO.File]::Exists($StatePath)
      $publishing = $false
      try {
        if ($exists) {
          $owner = [IO.File]::ReadAllText($StatePath) | ConvertFrom-Json
          if ($owner.token -ne $Token) { throw 'Handoff superseded by another attempt.' }
        }
        if (!$staged) {
          $stage = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
          try {
            if ($exists) {
              # Apply the destination DACL before writing JSON. Creating a file
              # with a descriptor alone may re-inherit the directory's rules.
              $section = [Security.AccessControl.AccessControlSections]::Access
              $acl = [IO.File]::GetAccessControl($StatePath, $section)
              $expected = $acl.GetSecurityDescriptorSddlForm($section)
              if ([IO.File]::GetAccessControl($tmp, $section).GetSecurityDescriptorSddlForm($section) -cne $expected) {
                $copy = [Security.AccessControl.FileSecurity]::new()
                $copy.SetSecurityDescriptorSddlForm($expected, $section)
                [IO.File]::SetAccessControl($tmp, $copy)
              }
            }
            $stage.Write($bytes, 0, $bytes.Length)
          } finally { $stage.Dispose() }
          $staged = $true
        }
        if ($exists) {
          $publishing = $true
          [Purge.HandoffState]::Publish($tmp, $StatePath)
        } else {
          [IO.File]::Move($tmp, $StatePath)
        }
        break
      } catch {
        $code = (Failure-Info $_).win32_code
        $creationRace = !$exists -and $code -in @(80,183)
        if ($creationRace) { $staged = $false } # restage with the new destination ACL
        if (!$staged) { [IO.File]::Delete($tmp) }
        # MoveFileEx can return ACCESS_DENIED when a reader is open. Retry
        # only this rename; persistent denial is reported with its actual code.
        $renameBusy = $publishing -and $code -eq 5
        if (($code -notin @(32,33) -and !$creationRace -and !$renameBusy) -or $timer.Elapsed.TotalSeconds -ge 3) { throw }
        Start-Sleep -Milliseconds 50
      }
    }
  } catch {
    $publishError = $_
    try { [IO.File]::Delete($tmp) } catch { Write-Warning ("Cannot clean staged handoff state: " + $_.Exception.Message) }
    throw $publishError
  }
  Add-Content -LiteralPath $log -Value (([DateTime]::UtcNow.ToString('o')) + ' ' + $phase + ' ' + $detail) -Encoding UTF8
}
try {
  Initialize-StateWriter
  Save-State 'ready'
  $appDir = Join-Path (Split-Path -Parent $AsarPath) 'app'
  if (-not (Test-Path -LiteralPath (Join-Path $appDir 'package.json'))) { throw 'Unpacked app/package.json is missing; original archive retained.' }
  $runtimeEntry = 'runtime\primary-runtime\dependencies\pnpm\bin\pnpm.mjs'
  $appRuntime = Join-Path $appDir 'runtime'
  if ((Test-Path -LiteralPath $appRuntime) -and ((Get-Item -LiteralPath $appRuntime -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unsafe Windows runtime link; reapply before handoff. Original archive retained.'
  }
  if ((Test-Path -LiteralPath (Join-Path (Split-Path -Parent $AsarPath) $runtimeEntry)) -and -not (Test-Path -LiteralPath (Join-Path $appDir $runtimeEntry) -PathType Leaf)) {
    $cli = Join-Path $appDir 'dsh\node_modules\@deepseek-ai\dsh-desktop-host\lib\cli.js'
    if (!(Test-Path -LiteralPath $cli -PathType Leaf) -or ![IO.File]::ReadAllText($cli).Contains('await runDesktopCli(join(dirname(dirname(runtimeDir)), "runtime"));')) {
      throw 'Unpacked CLI cannot locate the sibling runtime. Original archive retained.'
    }
  }
  $expectedHash = if (Test-Path -LiteralPath $AsarPath) { Archive-Hash $AsarPath } else { '' }
  Save-State 'waiting_for_quit'
  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $processName = [IO.Path]::GetFileNameWithoutExtension($ExePath)
  while ((Get-Date) -lt $deadline) {
    $alive = @(Get-Process -Name $processName -ErrorAction SilentlyContinue | Where-Object { try { $_.Path -and [string]::Equals($_.Path, $ExePath, [StringComparison]::OrdinalIgnoreCase) } catch { $false } })
    if ($alive.Count -gt 0) { Start-Sleep -Milliseconds $PollMilliseconds; continue }
    if (-not (Test-Path -LiteralPath $AsarPath)) {
      Save-State 'already_unsealed'
      Remove-Item -LiteralPath $lock -Force -ErrorAction SilentlyContinue
      exit 0
    }
    $owner = Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($owner.token -ne $Token) { exit 3 }
    if ((Archive-Hash $AsarPath) -ne $expectedHash) { throw 'Archive changed while waiting; original retained. Apply patches to the new version first.' }
    Save-State 'moving'
    try {
      # A unique backup is never overwritten or deleted, even on retry.
      Move-Item -LiteralPath $AsarPath -Destination $backup -ErrorAction Stop
    } catch {
      $failure = Failure-Info $_
      # Sharing/lock violations can clear after another process releases a
      # handle. Access denied, collisions, disk errors and unknown failures
      # need diagnosis, not 30 minutes falsely labelled 'waiting for unlock'.
      if ($failure.win32_code -notin @(32,33)) {
        Save-State 'failed' $_.Exception.Message $failure
        exit 1
      }
      Save-State 'waiting_for_unlock' $_.Exception.Message $failure
      Start-Sleep -Milliseconds $PollMilliseconds
      continue
    }
    if ((Test-Path -LiteralPath $AsarPath) -or -not (Test-Path -LiteralPath $backup)) { throw 'Archive move verification failed.' }
    if ((Archive-Hash $backup) -ne $expectedHash) { throw 'Backup hash verification failed; do not open DSH until recovered.' }
    Save-State 'complete' 'Archive preserved. Open DSH manually to load disk patches.'
    Remove-Item -LiteralPath $lock -Force -ErrorAction SilentlyContinue
    exit 0
  }
  Save-State 'expired' 'Timed out; original archive retained. Retry handoff after a full quit.'
  exit 2
} catch {
  $primary=Failure-Info $_
  $message=$_.Exception.Message
  try { Save-State 'failed' $message $primary } catch {
    # If even the failure state cannot be persisted, keep the original cause
    # in the independent helper log. Do not claim an acknowledgement or retry.
    $secondary=Failure-Info $_
    try {
      Add-Content -LiteralPath $log -Encoding UTF8 -ErrorAction Stop -Value (
        [DateTime]::UtcNow.ToString('o') + ' token=' + $Token + ' helper_pid=' + $PID +
        ' failed_to_save_failure primary_hresult=' + $primary.hresult +
        ' primary_win32=' + $primary.win32_code + ' state_write_hresult=' + $secondary.hresult +
        ' detail=' + $message)
    } catch {}
  }
  exit 1
}
`;

// ReplaceFile may briefly deny a new read handle even to a delete-sharing
// reader. An unreadable state must not cause a second helper to be scheduled.
function readStateFile(file) {
  for (let attempt = 0; ; attempt++) {
    try { return fs.readFileSync(file, "utf8"); }
    catch (error) {
      if (error.code === "ENOENT") return null;
      if (process.platform !== "win32" || error.code !== "EBUSY" || attempt >= 4) throw error;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 10);
    }
  }
}

export function readWindowsAsarHandoff(asar, { strict = false } = {}) {
  if (!asar) return null;
  try {
    const text = readStateFile(`${asar}.purge-handoff.json`);
    if (text === null) return null;
    const state = JSON.parse(text);
    const active = ["ready", "waiting_for_quit", "waiting_for_unlock", "moving", "starting"].includes(state.phase);
    let alive = false;
    if (Number.isInteger(state.pid) && state.pid > 0) {
      try { process.kill(state.pid, 0); alive = true; } catch (e) { alive = e.code === "EPERM"; }
    }
    const age = Date.now() - Date.parse(state.updated_at);
    if (state.phase === "starting" && (!Number.isFinite(age) || age > 30000)) {
      return { ...state, phase: "helper_stopped", detail: "No helper startup acknowledgement within 30 seconds. Inspect the .broker.log and Windows process or application-control events for this attempt." };
    }
    if (state.phase !== "starting" && active && !alive && age > 10000) {
      return { ...state, phase: "helper_stopped", detail: "Helper stopped before completion. Original state requires inspection; use the documented offline recovery if the launcher job ended." };
    }
    return state;
  } catch (error) {
    if (strict) throw error;
    return null;
  }
}

export function scheduleWindowsAsarHandoff({ exe, asar }, io = {}) {
  // Expand Windows 8.3 aliases before comparing with Get-Process.Path.
  try { exe = fs.realpathSync(exe); } catch { /* launch errors stay visible below */ }
  const start = io.spawn || spawn;
  const current = readWindowsAsarHandoff(asar, { strict: true });
  if (current && ["ready", "waiting_for_quit", "waiting_for_unlock", "moving", "starting"].includes(current.phase)) {
    return { scheduled: true, pending: true, already: true, manualQuit: true, restarting: false, handoff: current };
  }
  const token = randomUUID();
  const statePath = `${asar}.purge-handoff.json`;
  const script = path.join(os.tmpdir(), `dsh-purge-handoff-${token}.ps1`);
  fs.writeFileSync(script, WINDOWS_ASAR_HANDOFF_PS1, "utf8");
  const state = { token, phase: "starting", updated_at: new Date().toISOString() };
  fs.writeFileSync(`${asar}.rename-pending`, `${token}\n`, "utf8");
  fs.writeFileSync(statePath, JSON.stringify(state), "utf8");
  const recordFailure = (error) => {
    // Do not overwrite a newer attempt's handshake.
    try {
      const saved = JSON.parse(fs.readFileSync(statePath, "utf8"));
      if (saved.token === token) fs.writeFileSync(statePath, JSON.stringify({ ...saved, phase: "failed", detail: String(error.message || error), updated_at: new Date().toISOString() }));
    } catch { /* status file may be read-only; host must remain running */ }
  };
  let child;
  const launchLog = `${statePath}.launch.log`;
  const quote = value => "'" + String(value).replaceAll("'", "''") + "'";
  const encoded = value => Buffer.from(value, "utf16le").toString("base64");
  const invoke = `$ProgressPreference='SilentlyContinue'; & ${quote(script)} -ExePath ${quote(exe)} -AsarPath ${quote(asar)} -StatePath ${quote(statePath)} -Token ${quote(token)}`;
  // A normal Start-Process child inherits the launcher's Job Object. Use an
  // immediate same-user Task Scheduler COM task for a job-bound launcher only.
  // Never request elevation, store credentials, or start the application.
  const taskName = `dsh-purge-handoff-${token}`;
  const helperArgs = '-NoProfile -ExecutionPolicy Bypass -EncodedCommand ' + encoded(invoke);
  const broker = `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
${WINDOWS_JOB_QUERY_PS1}
$inJob=[PurgeJob]::Membership([Diagnostics.Process]::GetCurrentProcess().Handle)
$exe=Join-Path $PSHOME 'powershell.exe'
$argsText=${quote(helperArgs)}
$observed=$null
if ($inJob) {
  $taskName=${quote(taskName)}
  $service=New-Object -ComObject 'Schedule.Service'
  $service.Connect()
  $folder=$service.GetFolder('\\')
  $def=$service.NewTask(0)
  $def.Principal.LogonType=3
  $def.Principal.RunLevel=0
  $def.Settings.Hidden=$true
  $def.Settings.ExecutionTimeLimit='PT2H'
  $def.Settings.StartWhenAvailable=$true
  $action=$def.Actions.Create(0)
  $action.Path=$exe
  $action.Arguments=$argsText
  $action.WorkingDirectory=$env:TEMP
  $registered=$folder.RegisterTaskDefinition($taskName,$def,6,$null,$null,3)
  try {
    $null=$registered.Run($null)
  } finally {
    try { $folder.DeleteTask($taskName,0) } catch {}
  }
  $childPid=0
  Write-Output ("token=" + ${quote(token)} + " TaskScheduler.Run task=" + $taskName)
} else {
  $helper = Start-Process -PassThru -FilePath $exe -ArgumentList $argsText -WindowStyle Hidden -RedirectStandardOutput ${quote(launchLog)} -RedirectStandardError ${quote(launchLog + '.error')}
  $childPid=$helper.Id
  Write-Output ("token=" + ${quote(token)} + " Start-Process child_pid=" + $helper.Id)
  try {
    $observed=$helper
    $null=$observed.Handle
  } catch { $observed=$null }
}
# Liveness is a three-way question, not a boolean:
#
#   1. acknowledged  - the state file advanced past 'starting'. This is the only
#                      proof that counts, and it is checked before anything else
#                      below, so a helper that already reported ready wins even
#                      while it is tearing down.
#   2. gone          - Get-Process answers ObjectNotFound (when childPid > 0).
#   3. unknown       - anything else, or Task Scheduler (childPid == 0) where
#                      we rely on state file progression past 'starting'.
$deadline=[DateTime]::UtcNow.AddSeconds(20)
do {
  $row=$null
  try { $row=Get-Content -LiteralPath ${quote(statePath)} -Raw -Encoding UTF8 | ConvertFrom-Json } catch {}
  if ($row -and $row.token -ne ${quote(token)}) { exit 0 }
  if ($row -and $row.phase -ne 'starting') { exit 0 }
  if ($childPid -gt 0) {
    $gone=$false
    try {
      $null=Get-Process -Id $childPid -ErrorAction Stop
    } catch {
      # Only ObjectNotFound proves absence. Every other failure stays unknown.
      if ($_.CategoryInfo.Category -eq [System.Management.Automation.ErrorCategory]::ObjectNotFound -or $_.FullyQualifiedErrorId -like 'NoProcessFoundForGivenId*') { $gone=$true }
    }
    if ($gone) {
      $childCode='unknown'
      if ($observed) { try { if ($observed.HasExited) { $childCode=$observed.ExitCode } } catch {} }
      throw "Helper pid $childPid exited before acknowledging startup; child_exit_code=$childCode"
    }
  }
  Start-Sleep -Milliseconds 200
} while ([DateTime]::UtcNow -lt $deadline)
if ($childPid -gt 0) {
  throw "Helper pid $childPid did not acknowledge startup within 20 seconds; child_exit_code=unknown"
}
throw "Helper started through Task Scheduler ($taskName) did not acknowledge startup within 20 seconds; child_exit_code=unknown"`;
  const output = fs.openSync(`${statePath}.broker.log`, "a");
  try {
    child = start("powershell.exe", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded(broker)],
    { detached: false, stdio: ["ignore", output, output], windowsHide: true, shell: false, cwd: os.tmpdir() });
  } catch (error) {
    recordFailure(error);
    throw error;
  } finally {
    fs.closeSync(output);
  }
  child.on("error", recordFailure);
  child.on("exit", (code, signal) => {
    const saved = readWindowsAsarHandoff(asar);
    if (code !== 0 && saved?.token === token && ["starting", "helper_stopped"].includes(saved.phase)) {
      recordFailure(new Error(`Handoff broker failed (broker_exit_code=${code ?? "unknown"}, signal=${signal || "none"}); the helper exit code, if observed, is recorded separately in ${statePath}.broker.log`));
    }
  });
  child.unref();
  // starting is only a request, never proof the helper is ready or the archive moved.
  return { scheduled: true, pending: true, manualQuit: true, restarting: false, handoff: state };
}
