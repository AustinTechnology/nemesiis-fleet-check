# NemesIIS fleet check

One PowerShell script that answers three questions about a Windows server during the
December 2026 IIS disclosures
([CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748),
pre-authentication remote code execution in ASP.NET on IIS;
[CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705),
HTTP.sys information disclosure; and
[CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519),
IIS path equivalence):

1. **Is ASP.NET patched** for CVE-2026-142748?
2. **Is Windows patched** for CVE-2026-145705 and CVE-2026-105519?
3. **Is there evidence it was attacked or compromised?**

The third question is answered for CVE-2026-142748 only. No indicators have been published for
the OS-level CVEs, so they are assessed from vendor build/KB evidence. The process, web-root and
persistence checks would still catch what follows a successful attack through either flaw.

It is built to be pushed from an RMM (we use NinjaOne) across many servers, and to give a
verdict you can sort a fleet by.

## What it does

The script is read-only. It needs no modules, makes no network connections and changes nothing
on the host unless you ask it to save its report with `-OutFile`.

| Check | What it looks at |
| --- | --- |
| Patch status (ASP.NET) | Every `System.Web.dll` (Framework folders and GAC) against the fixed build for the OS build, plus whether a reboot is pending. |
| Patch status (OS) | OS build and installed hotpatch KBs against the Microsoft Security Update Guide fixed builds for CVE-2026-145705 and CVE-2026-105519. Build/KB evidence only. |
| Request logs | IIS W3C logs and HTTP.sys `HTTPERR` logs for exploit-shaped requests. Log folders are read from `applicationHost.config`, not assumed. Each request is classed by what its payload does (see [Payload classes](#payload-classes)). |
| ASP.NET events | Application log event 1309 with an exploit-shaped request path. This is the request evidence when IIS logging is not installed. |
| Compile artefacts | `Temporary ASP.NET Files` for compiled pages that carry the injected payload, classed the same way. |
| Dropped files | Known attacker file names in `C:\Windows\Temp` and the service-profile Temp folders, command output files (`o`, `e`) and the `W<digits>` stager folder. |
| Payload hashes | SHA-256 of recent Temp files, new web scripts and `C:\ProgramData\netsvc` against hashes published by Huntress and Cisco Talos. |
| Web roots | `zz_probe.txt`, keyed web shells named `_vti_<6 hex>.aspx` (any date), and web scripts or `web.config` files created or changed since the start date. |
| Persistence | The Python backdoor's `EdgeComponentStaging` folder, `MicrosoftEdgeUpdate.cmd` / `<8 hex>_svc.cmd` Startup entries and `MicrosoftEdgeUpdateTask<4 hex>` scheduled task, the miner's `C:\ProgramData\netsvc` folder, the `WinComponent` / `WinUpdate` / `WinWatchdog` tasks, Run value and Startup shortcut and `C:\ProgramData\winsvc.exe` that a PowerShell stager tried to create, and Image File Execution Options `Debugger` values. |
| Process history | Shells and recon tools started by `w3wp.exe`, from Security event 4688 or Sysmon event 1. |
| Live state | Suspicious running processes, connections to published C2 addresses, C2 names in the DNS cache. Addresses from the Cisco Talos list are reported as review leads. |
| Defender | Detections on exploit artefacts (compiled pages, web folders, stager names) are strong evidence, because the file itself may be quarantined. Other detections are review items. |
| PowerShell log | PowerShell events recorded under an application pool identity (SID `S-1-5-82-...`). |
| Context | New services and new local users since the start date. |

## Quick run

To run the latest version straight from GitHub, paste this into an elevated PowerShell window:

```powershell
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $f = Join-Path $env:TEMP 'Invoke-NemesIISCheck.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/AustinTechnology/nemesiis-fleet-check/main/Invoke-NemesIISCheck.ps1', $f); powershell -NoProfile -ExecutionPolicy Bypass -File $f
```

From an elevated Command Prompt, or as an RMM command line:

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; $f = Join-Path $env:TEMP 'Invoke-NemesIISCheck.ps1'; (New-Object Net.WebClient).DownloadFile('https://raw.githubusercontent.com/AustinTechnology/nemesiis-fleet-check/main/Invoke-NemesIISCheck.ps1', $f); powershell -NoProfile -ExecutionPolicy Bypass -File $f; exit $LASTEXITCODE"
```

It saves the script to `%TEMP%` and runs it from there, so the exit code and the parameters below
work as normal (add them after `-File $f`). This runs whatever is on `main` at that moment: read
the script first, or pin a commit by replacing `main` in the URL with a commit hash. The server
needs outbound HTTPS to `raw.githubusercontent.com`; the script itself still makes no network
connections. Do not paste the script text through a console or a JSON field instead: see
[Limits](#limits) on copies altered in transit.

## Usage

Run as SYSTEM or an elevated administrator, on Windows PowerShell 4.0 or later.

```powershell
.\Invoke-NemesIISCheck.ps1
.\Invoke-NemesIISCheck.ps1 -Since 2026-12-01 -MaxLogMinutes 20
.\Invoke-NemesIISCheck.ps1 -OutFile C:\ProgramData\nemesiis-check.json
```

| Parameter | Default | Meaning |
| --- | --- | --- |
| `-Since` | `2026-12-07` | UTC date to hunt from. |
| `-MaxLogMinutes` | `10` | Time budget for the log scan. Newest logs are read first; skipped files are reported. |
| `-OutFile` | none | Save the full JSON report to this path on the host. |
| `-PatchField` | none | NinjaOne custom field to receive the patch verdict. |
| `-CompromiseField` | none | NinjaOne custom field to receive the compromise verdict. |
| `-SummaryField` | none | NinjaOne custom field to receive the one-line summary. |

### NinjaOne

Add the script to the library as a PowerShell script that runs as System. To write results to
custom fields, create text fields and pass their names with the three `-...Field` parameters,
or define script variables named `nemesiisPatchField`, `nemesiisCompromiseField` and
`nemesiisSummaryField`. A non-zero exit code marks the run as failed, so the exit code can
drive a condition or alert.

If an application allowlisting product is in use, note that the script starts a 64-bit
`powershell.exe` when it is launched from a 32-bit process.

## Output

The first line is a summary. It is followed by per-DLL, `[OS-CVE]`, `[STRONG]`, `[REVIEW]` and
`[GAP]` lines, then the full report as JSON after a `--- JSON ---` marker. Times are UTC.

```text
=== NemesIIS WEB01: patch=VULNERABLE osCves=VULNERABLE cve145705=PATCHED cve105519=VULNERABLE compromise=INDICATORS_FOUND exploitRequests=16 http200=1 compiled=1 gaps=1 checked=2026-12-10T03:48:31Z
  [VULNERABLE] 4.8.4800.0 (fixed in 4.8.4813.0) C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll
  [OS-CVE] CVE-2026-145705 PATCHED - Build 10.0.20348.6016 is at or above 10.0.20348.6016 (KB5133464).
  [OS-CVE] CVE-2026-105519 VULNERABLE - Build 10.0.20348.6016 is below vendor fixed build 10.0.20348.6019 (KB5143584).
  [STRONG] 1 exploit request(s) answered HTTP 200, first 2026-12-09 22:58:15 UTC from 203.0.113.61
  [STRONG] 1 injected page(s) compiled by ASP.NET, first 2026-12-09T22:58:15 UTC
  [GAP]    No process-creation events (Security 4688 / Sysmon 1) since the start date: w3wp.exe child processes cannot be checked
  ACTION: install the applicable December 2026 Windows update (the 10 December out-of-band cumulative covers both CVE-2026-145705 and CVE-2026-105519) and restart.
  ACTION: treat as compromised. Do NOT reboot or clean up. Isolate, preserve logs + Temporary ASP.NET Files, then patch and rotate machine keys/secrets.
```

### Payload classes

A request answered with HTTP 200, or a compiled page, is classed by the worst thing its code does.

| Class | Meaning | What it changes |
| --- | --- | --- |
| `COMMAND` | Starts an operating-system command (`WScript.Shell`, `Process.Start`, `.Exec(`). The command itself is often in a header or POST body and is not logged. | Assume everything the application pool identity can read is exposed. |
| `LOADER` | Loads further code into the worker process. | As above; nothing may be on disk. |
| `FILE_WRITE` | Writes a file. | Look for web shells beyond the known names. |
| `KEY_THEFT` | Reads the ASP.NET machineKey or the auto-generated keys from memory. | Rotate machine keys. The patch does not undo this. |
| `FILE_READ` | Reads files, a directory listing or the application path. | Review what secrets sit in the web folders. |
| `MARKER` | Proves code execution and nothing else (a response header, a string, the machine name). | The server was exploitable and exploited; no data access seen in this request. |
| `OTHER` | Not recognised. | Read the payload in the JSON. |

### OS CVE verdict

| Verdict | Meaning |
| --- | --- |
| `PATCHED` | OS build is at or above the vendor fixed build for both CVEs. |
| `PATCHED_HOTPATCH` | A hotpatch KB is installed and the build is at or above its hotpatch baseline. Per-CVE status only: the overall verdict shows `PATCHED`. |
| `PATCHED_REBOOT_PENDING` | Fixed build on disk but a restart is pending. |
| `VULNERABLE` | Build is below the vendor fixed build for at least one CVE. |
| `REVIEW` | The OS build is not in the vendor advisory (not cleared, not "unaffected"). |
| `UNKNOWN` | OS build, revision or product could not be read. |

The per-CVE detail is in `OsCves` in the JSON, including the fixed build and KB that
were compared. `PATCHED_HOTPATCH` is only used when `Get-HotFix` lists the hotpatch KB. On a
host without IIS, an unpatched CVE-2026-105519 is reported as `NOT_APPLICABLE_NO_IIS`.

### Patch verdict

| Verdict | Meaning |
| --- | --- |
| `PATCHED` | Every `System.Web.dll` is at or above the fixed build and no reboot is pending. |
| `PATCHED_REBOOT_PENDING` | Fixed on disk, but the server has not restarted. Treat as vulnerable until it has. |
| `VULNERABLE` | At least one `System.Web.dll` is below the fixed build. |
| `NO_FIX_LISTED` | No fix is listed for this OS build (for example Server 2012 R2) or the build is not in the table. |
| `UNKNOWN` | The OS build or the DLLs could not be read. |
| `NOT_APPLICABLE_NO_IIS` | The IIS service is not installed, so the ASP.NET checks are skipped. OS-level CVE status is still reported. |

### Compromise verdict

| Verdict | Meaning |
| --- | --- |
| `INDICATORS_FOUND` | Evidence that attacker code ran, or attacker tooling is present. Treat the server as compromised. |
| `ATTEMPTS_REACHED_ASPNET` | Exploit requests were answered with HTTP 500 by a site that runs classic ASP.NET, or ASP.NET logged event 1309 for one, so they may have reached the compiler. Look closer. A 500.19 (IIS configuration error) or a 500 from a site without ASP.NET in its pipeline does not count: those are reported as `Answered500BeforeAspNet` and give `ATTEMPTS_ONLY`. |
| `ATTEMPTS_ONLY` | Exploit requests were seen and rejected. |
| `REVIEW` | No exploit evidence, but something needs a human look, such as a new web script. |
| `NO_EVIDENCE_FOUND` | Nothing found in what the script could see. |

### Exit code

| Exit | Meaning |
| --- | --- |
| 0 | Patched and nothing found. A host without IIS still needs the Windows update to get 0. |
| 1 | `INDICATORS_FOUND`. |
| 2 | Not patched: `PatchVerdict` is `VULNERABLE`, `NO_FIX_LISTED`, `PATCHED_REBOOT_PENDING` or `UNKNOWN`, or `OsCveVerdict` is `VULNERABLE`, `PATCHED_REBOOT_PENDING` or `UNKNOWN`. |
| 3 | Patched, but exploit attempts or review items were found. |

## If it reports indicators

Do not reboot and do not clean up: both destroy evidence. Isolate the server, preserve the IIS
and HTTPERR logs, `C:\Windows\Temp` and `Temporary ASP.NET Files`, then patch. Rotate ASP.NET
machine keys and any secrets stored on the server afterwards, because a stolen machineKey lets
an attacker back in after the patch.

## Limits

- **`NO_EVIDENCE_FOUND` is not a clean bill of health.** Payloads can run entirely in memory.
  Always read the `[GAP]` lines: they say when IIS logging is missing, when process auditing is
  off, or when the log scan ran out of time.
- **Patching removes evidence.** The .NET update and the restart empty the ASP.NET compile cache.
  On every server we patched, the compiled exploit pages were gone afterwards and survived only in
  the pre-patch snapshot. Take a snapshot before patching, and run this check before the restart
  if you can. The script reports a gap when requests were answered 200 but no compiled page remains.
- **Machine-key theft is quiet.** On the servers where keys were stolen, the payload ran inside
  the IIS worker process and started nothing, so process-based EDR raised no alert. The compiled
  pages and the request log were the only traces. Response bodies are never logged, so what was
  returned has to be inferred from the payload.
- **A copy altered in transit gives wrong answers.** One of our runs used a copy whose `\u0085`-style
  escapes had been decoded by a transfer tool. Every request then scored as an exploit attempt
  (68,515 on a server with one real request). The script now tests its own classifier and refuses
  to scan logs if the test fails. Download the file, do not paste it.
- **New web scripts are often the update.** The December cumulative update rewrites the RD Web
  Access pages, and rotating keys rewrites `web.config`. Both show up as review items.
- **An HTTP 200 is treated as a strong indicator.** An application that answers 200 to any URL
  could trip this on a failed attempt. Confirm with a compile artefact.
- **Not covered:** in-memory-only payloads, machineKey theft that left no compile artefact,
  zipped log archives, web roots on network shares, and a relocated ASP.NET `tempDirectory`.
- **The ASP.NET fixed-build table** comes from OffSeq's toolkit and has not been independently
  checked against Microsoft's update guide by us. The OS-level table is taken directly from the
  Microsoft Security Update Guide affected-product data retrieved 2026-12-11; it goes stale
  after the next cumulative update. `VendorTableDate` in the JSON records the retrieval date.
- **OS-level CVEs are patch state only.** Microsoft has published no indicators for
  CVE-2026-145705 or CVE-2026-105519, and the request that triggers CVE-2026-105519 is not
  public. A patched result does not rule out earlier access.
- **A hash match identifies a payload, not how it arrived.** The hash check covers recent
  top-level files in the Temp folders, new web scripts and `C:\ProgramData\netsvc`: up to 256
  files, 32 MiB each, 256 MiB in total. Skipped files are reported as a gap.
- **Indicators date quickly.** File names, hashes and addresses reflect reporting up to
  11 December 2026.

## Credits

- OS fixed builds and KBs: [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
  affected-product API, retrieved 2026-12-11.
- Fixed-build table and version logic: [OffSeq nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT).
- Payload classes, stager persistence names and the lessons under Limits: Austin Technology's own
  incident response across affected servers, 9 to 11 December 2026.
- Indicators and detection guidance: [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
  and its [indicator list](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv),
  [Cisco Talos](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/),
  [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748),
  [Searchlight Cyber](https://www.slcyber.io/research/nemesiis-writeup) and
  [Microsoft's Azure WAF rules](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359).

## License

[MIT](LICENSE). Provided as is, with no warranty. Only run it on systems you are authorised to inspect.