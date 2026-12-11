# NemesIIS fleet check

## Quick run

Paste this into an elevated PowerShell window on the server:

```powershell
irm https://raw.githubusercontent.com/AustinTechnology/nemesiis-fleet-check/main/Invoke-NemesIISCheck.ps1 | iex
```

- It downloads the latest version from GitHub, runs it and prints the result. It changes nothing on the server.
- If it fails with "Could not create SSL/TLS secure channel" (common on Windows Server 2016 and
  older), run `[Net.ServicePointManager]::SecurityProtocol = 'Tls12'` first and try again.
- It runs whatever is on `main` at that moment. Read the script first, or replace `main` in the
  URL with a commit hash to pin a version.
- For parameters, a saved report or an RMM exit code, download the file and see
  [Running it](#running-it).

## What it is

One read-only PowerShell script that answers three questions about a Windows server during the
December 2026 IIS disclosures:

1. **Is .NET Framework patched** for NemesIIS
   ([CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)),
   the pre-authentication remote code execution flaw in ASP.NET on IIS?
2. **Is Windows patched** for the HTTP.sys flaw
   ([CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705))
   and the 10 December IIS flaw
   ([CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519))?
3. **Is there evidence the server was attacked or compromised** through NemesIIS?

It needs no modules and makes no network connections. It is built to be pushed from an RMM
(we use NinjaOne) across many servers and to give a verdict you can sort a fleet by.

No indicators have been published for the two Windows flaws, so question 3 covers NemesIIS. The
process, web-folder and persistence checks would still catch what follows an attack through any
of the three.

## What it checks

| Area | What it looks at |
| --- | --- |
| Patch state | Every `System.Web.dll` against the fixed .NET build. The OS build and hotpatch KBs against Microsoft's fixed builds for the two Windows flaws. Whether a restart is pending. |
| Requests | IIS and HTTP.sys logs for exploit-shaped requests, and what each answered request's payload did. ASP.NET event 1309 when IIS logging is absent. |
| Files | Compiled exploit pages in `Temporary ASP.NET Files`. Known attacker file names and published payload hashes in the Temp folders. Web shells and new scripts in the web roots. |
| Persistence | Known scheduled tasks, Startup entries, Run values and staging folders. Image File Execution Options debuggers. |
| Activity | Shells started by the IIS worker process (Security 4688 or Sysmon 1), PowerShell run as an application pool identity, suspicious running processes, connections to published command-and-control addresses, Defender detections. |

Every indicator (hashes, addresses, file and task names) sits in one block near the top of the
script, with its source.

## Running it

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
| `-OutFile` | none | Save the full JSON report to this path on the server. |
| `-PatchField`, `-CompromiseField`, `-SummaryField` | none | NinjaOne custom fields to receive the .NET patch verdict, the compromise verdict and the one-line summary. |

**NinjaOne:** add the script to the library as a PowerShell script that runs as System. Create
text custom fields and pass their names with the three `-...Field` parameters, or define script
variables named `nemesiisPatchField`, `nemesiisCompromiseField` and `nemesiisSummaryField`. A
non-zero exit code marks the run as failed, so it can drive a condition or alert.

If an application allowlisting product is in use, note that the script starts a 64-bit
`powershell.exe` when it is launched from a 32-bit process.

## Reading the output

A short summary comes first, then the findings, then one `SUMMARY:` line for RMM use, then the
full report as JSON after a `--- JSON ---` marker. Times are UTC.

```text
=== NemesIIS check: WEB01   checked 2026-12-10T03:48:31Z
  Microsoft Windows Server 2022 Standard build 20348.6016 | last boot 2026-11-14T18:02:11Z | restart pending: False

  .NET Framework  CVE-2026-142748 : VULNERABLE - 2 of 4 System.Web.dll file(s) below the fixed build
  HTTP.sys        CVE-2026-145705 : PATCHED - Build 10.0.20348.6016 is at or above 10.0.20348.6016 (KB5133464).
  IIS             CVE-2026-105519 : VULNERABLE - Build 10.0.20348.6016 is below vendor fixed build 10.0.20348.6019 (KB5143584).
  Compromise                      : INDICATORS_FOUND - 16 exploit request(s), 1 answered HTTP 200, 1 compiled page(s), 1 coverage gap(s)

  [.NET]   VULNERABLE 4.8.4800.0 (fixed in 4.8.4813.0) C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll
  [STRONG] 1 exploit request(s) answered HTTP 200 (KEY_THEFT=1), first 2026-12-09 22:58:15 UTC from 203.0.113.61
  [STRONG] 1 injected page(s) compiled by ASP.NET (KEY_THEFT=1), first 2026-12-09T22:58:15 UTC
  [GAP]    No process-creation events (Security 4688 / Sysmon 1) since the start date: w3wp.exe child processes cannot be checked
  ACTION: install the December 2026 .NET Framework security update and restart.
  ACTION: install the December 2026 Windows update (the 10 December out-of-band cumulative covers both CVE-2026-145705 and CVE-2026-105519) and restart.
  ACTION: treat as compromised. Do NOT reboot or clean up. Isolate, preserve logs + Temporary ASP.NET Files, then patch and rotate machine keys/secrets.

SUMMARY: NemesIIS WEB01: patch=VULNERABLE osCves=VULNERABLE cve145705=PATCHED cve105519=VULNERABLE compromise=INDICATORS_FOUND exploitRequests=16 http200=1 compiled=1 gaps=1 checked=2026-12-10T03:48:31Z
```

`[STRONG]` lines are evidence that attacker code ran or attacker tooling is present. `[REVIEW]`
lines need a human look. `[GAP]` lines say what the script could not see: always read them.

### Patch status

| Status | Meaning |
| --- | --- |
| `PATCHED` | At or above the fixed build. |
| `PATCHED_HOTPATCH` | A hotpatch KB is installed (Windows flaws only). |
| `PATCHED_REBOOT_PENDING` | Fixed files are on disk but the server has not restarted. Treat as vulnerable until it has. |
| `VULNERABLE` | Below the fixed build. |
| `NO_FIX_LISTED` | No .NET fix is listed for this Windows version (for example Server 2012 R2). |
| `NOT_APPLICABLE_NO_IIS` | IIS is not installed, so the flaw cannot be reached. The update is still worth installing. |
| `NOT_LISTED_IN_ADVISORY` | Microsoft's advisory does not list this OS build for that flaw. Not the same as unaffected. |
| `UNKNOWN` | The OS build or files could not be read. |

### Compromise verdict

| Verdict | Meaning |
| --- | --- |
| `INDICATORS_FOUND` | Evidence that attacker code ran, or attacker tooling is present. Treat the server as compromised. |
| `ATTEMPTS_REACHED_ASPNET` | Exploit requests reached ASP.NET (HTTP 500 from a site that runs ASP.NET, or ASP.NET event 1309) but nothing shows they ran. Look closer. |
| `ATTEMPTS_ONLY` | Exploit requests were seen and rejected. |
| `REVIEW` | No exploit evidence, but something needs a human look, such as a new web script. |
| `NO_EVIDENCE_FOUND` | Nothing found in what the script could see. Not a clean bill of health. |

### Payload classes

Each request answered with HTTP 200, and each compiled page, is classed by the worst thing its
code does.

| Class | The payload | What to do |
| --- | --- | --- |
| `COMMAND` | Starts an operating-system command. The command is often in a header or POST body and is not logged. | Assume everything the application pool identity can read is exposed. |
| `LOADER` | Loads further code into the worker process. | As above; nothing may be on disk. |
| `FILE_WRITE` | Writes a file. | Look for web shells beyond the known names. |
| `KEY_THEFT` | Reads the ASP.NET machineKey from memory. | Rotate machine keys. The patch does not undo this. |
| `FILE_READ` | Reads files, a directory listing or the application path. | Review what secrets sit in the web folders. |
| `MARKER` | Proves code execution and nothing else. | The server was exploited; no data access seen in that request. |
| `OTHER` | Not recognised. | Read the payload in the JSON. |

### Exit code

| Exit | Meaning |
| --- | --- |
| 0 | Patched and nothing found. |
| 1 | `INDICATORS_FOUND`. |
| 2 | Not patched, restart pending, or patch state unknown, for .NET or Windows. |
| 3 | Patched, but exploit attempts or review items were found. |

## If it reports indicators

Do not reboot and do not clean up: both destroy evidence. Isolate the server, take a snapshot,
and preserve the IIS and HTTPERR logs, `C:\Windows\Temp` and `Temporary ASP.NET Files`. Then
patch. Rotate ASP.NET machine keys and any secrets stored on the server afterwards, because a
stolen machineKey lets an attacker back in after the patch.

## Limits

- **`NO_EVIDENCE_FOUND` is not a clean bill of health.** Payloads can run entirely in memory, and
  machine-key theft starts no process, so process-based EDR does not see it.
- **Patching removes evidence.** The .NET update and restart empty the ASP.NET compile cache.
  Snapshot first, and run this check before the restart if you can.
- **An HTTP 200 is treated as strong evidence.** An application that answers 200 to any URL could
  trip this on a failed attempt. Confirm with a compiled page.
- **Review items are often the update itself.** The December cumulative update rewrites the RD Web
  Access pages, and rotating keys rewrites `web.config`.
- **Windows flaws are patch state only.** A patched result does not rule out earlier access.
- **Not covered:** zipped log archives, web roots on network shares, a relocated ASP.NET
  `tempDirectory`, and files beyond the hash check's bounds (256 files, 32 MB each).
- **Download the file, do not paste it.** A copy altered in transit can misread every request. The
  script tests its own request classifier and refuses to scan logs if the test fails.
- **Indicators and fixed-build tables date quickly.** They reflect reporting to 11 December 2026.
  The .NET table comes from OffSeq's toolkit and has not been independently checked by us; the
  Windows table is from Microsoft's Security Update Guide (`VendorTableDate` in the JSON).

## Credits

- Windows fixed builds and KBs: [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519).
- .NET fixed-build table and version logic: [OffSeq nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT).
- Indicators and detection guidance: [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)
  and its [indicator list](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv),
  [Cisco Talos](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/),
  [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748),
  [Searchlight Cyber](https://www.slcyber.io/research/nemesiis-writeup) and
  [Microsoft's Azure WAF rules](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359).
- Payload classes and several checks come from Austin Technology's own incident response,
  9 to 11 December 2026. The script comments say which.

## License

[MIT](LICENSE). Provided as is, with no warranty. Only run it on systems you are authorised to inspect.
