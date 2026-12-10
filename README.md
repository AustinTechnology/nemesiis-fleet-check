# NemesIIS fleet check

One PowerShell script that answers two questions about a Windows server during the
NemesIIS outbreak ([CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748),
pre-authentication remote code execution in ASP.NET on IIS):

1. **Is it patched?**
2. **Is there evidence it was attacked or compromised?**

It is built to be pushed from an RMM (we use NinjaOne) across many servers, and to give a
verdict you can sort a fleet by.

> **Status:** written on 10 December 2026 during live incident response. The log classifier is
> tested against real exploit requests and the OffSeq test fixtures, and the whole script has
> run end to end against a mocked Windows tree under PowerShell 7. Run it on one server you
> know well before pushing it to a fleet, and read the [limits](#limits).

## What it does

The script is read-only. It needs no modules, makes no network connections and changes nothing
on the host unless you ask it to save its report with `-OutFile`.

| Check | What it looks at |
| --- | --- |
| Patch status | Every `System.Web.dll` (Framework folders and GAC) against the fixed build for the OS build, plus whether a reboot is pending. |
| Request logs | IIS W3C logs and HTTP.sys `HTTPERR` logs for exploit-shaped requests. Log folders are read from `applicationHost.config`, not assumed. |
| Compile artefacts | `Temporary ASP.NET Files` for compiled pages that carry the injected payload. Flags payloads that read the ASP.NET machineKey. |
| Dropped files | Known attacker file names in `C:\Windows\Temp` and the service-profile Temp folders. |
| Web roots | `zz_probe.txt`, and web scripts or `web.config` files created or changed since the start date. |
| Process history | Shells and recon tools started by `w3wp.exe`, from Security event 4688 or Sysmon event 1. |
| Live state | Suspicious running processes, connections to published C2 addresses, C2 names in the DNS cache. |
| Context | Defender detections, new services and new local users since the start date. |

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

The first line is a summary. It is followed by `[STRONG]`, `[REVIEW]` and `[GAP]` lines, then
the full report as JSON after a `--- JSON ---` marker. Times are UTC.

```text
=== NemesIIS WEB01: patch=VULNERABLE compromise=INDICATORS_FOUND exploitRequests=16 http200=1 compiled=1 gaps=1 checked=2026-12-10T03:48:31Z
  [VULNERABLE] 4.8.4800.0 (fixed in 4.8.4813.0) C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll
  [STRONG] 1 exploit request(s) answered HTTP 200, first 2026-12-09 22:58:15 UTC from 203.0.113.61
  [STRONG] 1 injected page(s) compiled by ASP.NET, first 2026-12-09T22:58:15 UTC
  [GAP]    No process-creation events (Security 4688 / Sysmon 1) since the start date: w3wp.exe child processes cannot be checked
  ACTION: treat as compromised. Do NOT reboot or clean up. Isolate, preserve logs + Temporary ASP.NET Files, then patch and rotate machine keys/secrets.
```

### Patch verdict

| Verdict | Meaning |
| --- | --- |
| `PATCHED` | Every `System.Web.dll` is at or above the fixed build and no reboot is pending. |
| `PATCHED_REBOOT_PENDING` | Fixed on disk, but the server has not restarted. Treat as vulnerable until it has. |
| `VULNERABLE` | At least one `System.Web.dll` is below the fixed build. |
| `NO_FIX_LISTED` | No fix is listed for this OS build (for example Server 2012 R2) or the build is not in the table. |
| `UNKNOWN` | The OS build or the DLLs could not be read. |
| `NOT_APPLICABLE_NO_IIS` | The IIS service is not installed. Nothing else is checked. |

### Compromise verdict

| Verdict | Meaning |
| --- | --- |
| `INDICATORS_FOUND` | Evidence that attacker code ran, or attacker tooling is present. Treat the server as compromised. |
| `ATTEMPTS_REACHED_ASPNET` | Exploit requests were answered with HTTP 500, so they reached the compiler. Look closer. |
| `ATTEMPTS_ONLY` | Exploit requests were seen and rejected. |
| `REVIEW` | No exploit evidence, but something needs a human look, such as a new web script. |
| `NO_EVIDENCE_FOUND` | Nothing found in what the script could see. |

### Exit code

| Exit | Meaning |
| --- | --- |
| 0 | Patched and nothing found, or no IIS. |
| 1 | `INDICATORS_FOUND`. |
| 2 | Not patched: `VULNERABLE`, `NO_FIX_LISTED`, `PATCHED_REBOOT_PENDING` or `UNKNOWN`. |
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
- **An HTTP 200 is treated as a strong indicator.** An application that answers 200 to any URL
  could trip this on a failed attempt. Confirm with a compile artefact.
- **Not covered:** in-memory-only payloads, machineKey theft that left no compile artefact,
  zipped log archives, web roots on network shares, a relocated ASP.NET `tempDirectory`, and
  the separate HTTP.sys flaw CVE-2026-145705.
- **The fixed-build table** comes from OffSeq's toolkit and has not been independently checked
  against Microsoft's update guide by us.
- **Indicators date quickly.** File names and addresses reflect reporting up to 10 December 2026.

## Credits

- Fixed-build table and version logic: [OffSeq nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT).
- Indicators and detection guidance: [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet),
  [Field Effect](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748),
  [Searchlight Cyber](https://www.slcyber.io/research/nemesiis-writeup) and
  [Microsoft's Azure WAF rules](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359).

## License

[MIT](LICENSE). Provided as is, with no warranty. Only run it on systems you are authorised to inspect.
