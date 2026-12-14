# SHiFT Camera Diagnostic

Independent, temporary SFSE diagnostic. Not a compatibility fix. Does not require SAD or the SHiFT DualSense compatibility patch. It only observes the camera hook reported by SHiFT and records address ownership. No game or other DLL code is patched, no hooks are installed, no input is injected, no save data is modified. Not affiliated with the original SHiFT author.

## Supported runtime

Starfield 1.16.244.0, Windows x64, SFSE task interface v1. The runtime is checked in the exported metadata and at load. The probe uses the ThirdPersonState vtable RVA `0x4D05BC8` and zero-based slot 12 (`0x4D05C28`) reported in the supplied SHiFT log. This slot was verified against SHiFT logs on the supported runtime during normal operation and a Stride conflict test. The diagnostic does not depend on Address Library or CommonLibSF; the minimal SFSE ABI is based on CommonLibSF's bundled SFSE Interfaces.h. No game class objects are accessed. Other game runtimes are not supported.

## Installation

Download the DLL archive from [Releases](https://github.com/VexenDeimos/SHiFT-Camera-Diagnostic/releases/latest) and install with MO2 or Vortex. Requires SFSE and Starfield 1.16.244.0. SHiFT is needed to reproduce SHiFT-specific issues, but not to load the diagnostic. SAD and DualSense controllers are not required. Remove the diagnostic after troubleshooting.

## Build

From a Visual Studio Developer PowerShell or your usual xmake Windows toolchain:

```powershell
xmake f -c -p windows -a x64 -m release -y
xmake build hook-decode-tests
xmake run hook-decode-tests
xmake build trampoline-scan-tests
xmake run trampoline-scan-tests
xmake build SHiFTCameraDiagnostic
```

Output: `build\windows\x64\release\SHiFTCameraDiagnostic.dll` (verify actual xmake output). Package only this DLL under `SFSE\Plugins\` for MO2/Vortex, or install to `Data\SFSE\Plugins\SHiFTCameraDiagnostic.dll` manually. Do not overwrite Shift.dll or the compatibility patch. Remove or disable this diagnostic when troubleshooting is complete.

## Capture

1. Start a fresh game process with the diagnostic and the desired SHiFT setup. Load a save. Test switching shoulders, and reproduce the recovery warning. Allow 10 seconds after the failure, then exit.
2. Send `SHiFTCameraDiagnostic.log` and the original SHiFT log from **that exact game session**. Also send the DualSense compatibility log if that patch is enabled. Logs are normally under `Documents\My Games\Starfield\SFSE\Logs\` (the diagnostic uses the Windows Documents known folder, including redirection). If that location cannot be opened, the diagnostic tries `%TEMP%\SHiFTCameraDiagnostic.log`. The Logs directory is created automatically. An old diagnostic log directly under SFSE is not moved or deleted. Preload and Load entries are flushed before the runtime/interface checks. If neither log exists, inspect `SFSE\Logs\sfse.log` for the DLL name and loader rejection. Preload performs logging only; the camera probe still starts during Load. A missing task interface is explicitly reported and permits startup snapshots only.
3. Run the same test with the DualSense patch disabled if necessary. Use keyboard controls for that test.

The diagnostic records loaded module filenames (not full paths), bases, sizes, startup milestones, slot changes and target bytes. It samples via SFSE's permanent task interface at most every 250 ms, plus startup message callbacks, with a 10 second unchanged-state heartbeat. All log writes are flushed. Snapshot errors are logged without making an ownership claim. Reads are constrained by VirtualQuery, the loaded game image size, and ReadProcessMemory. Direct and common indirect x64 jump patterns are followed up to eight hops; other patterns remain unresolved. The diagnostic uses no executable memory writes. The initial full loaded DLL inventory, subsequent load/unload deltas, bounded private executable byte windows and process addresses are included in the log: review before sharing publicly.

## Interpretation

`MODULE name=... base=... size=...` establishes a module range for that session. `CAMERA_SLOT12` names the DLL containing the current target, including supported direct jump destinations. A target outside enumerated image ranges is labeled UNATTRIBUTED, not automatically assigned to a mod. A normal hook can coexist with SHiFT. An address inside a DLL proves containment, not who installed the hook or who caused recovery to fail. A sampled change may miss short-lived changes; ordinary function bodies and the validity of active camera objects are not decoded. For private executable targets, the diagnostic captures up to 256 readable bytes within the current region and searches for common relative call/jump, RIP-indirect call/jump, and immediate-register call/jump byte patterns. CANDIDATE entries are only pattern matches with destinations inside enumerated executable image memory. They can match embedded data or unreachable instructions and are NOT proof of a real executed call, hook creator, or conflict. At most 32 candidate destinations per private hop are emitted; raw bytes are not included in change comparison because a trampoline can contain mutable counters. A candidate or entry-byte change, startup milestone or 10-second heartbeat triggers logging. There is no complete instruction decoder and no automatic SHiFT log reader; compare timestamps manually. Module inventory is emitted once then as deltas, preserving MODULE name= records for the existing helper. This does not bypass SHiFT's integrity checks. Use the original Shift log to identify previously chained targets, compare their addresses against the module maps in the same diagnostic log, and correlate by timestamps. Never match addresses from different launches (ASLR).

Optional PowerShell helper (same-session logs only):

```powershell
.\Resolve-ShiftHook.ps1 -ShiftLog C:\Logs\Shift.log -DiagnosticLog C:\Logs\SHiFTCameraDiagnostic.log
```

## Reporting a problem

Open a [GitHub issue](https://github.com/VexenDeimos/SHiFT-Camera-Diagnostic/issues/new/choose) and attach the logs from the same game launch. Include your Starfield and SHiFT versions, other camera mods, steps to reproduce, and whether the DualSense compatibility patch is enabled. Review logs before sharing; GitHub issues and attachments are public. If direct attachment fails, attach a ZIP containing the logs. Do not post unrelated personal information or save files.

## Validation

The diagnostic behavior in v1.0.0 is unchanged from the live-tested v0.1.3 development build.

| Scenario | Observed result |
|---|---|
| Normal SHiFT operation | Trampoline candidate resolves to `Shift.dll+0x153F0`; SHiFT restores camera binding normally |
| Stride conflict | Trampoline candidate resolves to `DyMC.dll+0x2A020`; shoulder swapping fails and SHiFT logs only its version |
| Module inventory | Initial full inventory followed by load/unload deltas |
| Log path | `Documents\My Games\Starfield\SFSE\Logs\SHiFTCameraDiagnostic.log` |

Portable unit tests cover nine jump decoder checks and eleven bounded reference scanner checks. The original reported recovery-loop failure has not been reproduced locally. The diagnostic does not fix camera conflicts, prove which DLL wrote a hook, or establish that a hook participant caused a failure. A missing candidate does not rule out a conflict.

## Credits

Developed by VexenDeimos as an independent troubleshooting tool. SHiFT and SFSE belong to their respective authors. The minimal SFSE interface declarations are based on CommonLibSF's SFSE interfaces; this project is not endorsed by those projects.
