<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) patch status + compromise triage for one Windows host, plus
  OS-level patch state for CVE-2026-145705 and CVE-2026-105519. Read-only.

.DESCRIPTION
  Built for RMM use (NinjaOne etc): run as SYSTEM, Windows PowerShell 4.0+, no modules, no network access.
  Changes nothing on the host unless -OutFile is given (writes the JSON report there).

  PATCH      every System.Web.dll (Framework folders + GAC) compared with the fixed build for this OS build.
             Fixed-build table and logic from OffSeq nemesiis-check (MIT), commit bffb494.
             Also compares the OS build and installed hotpatch KBs with the Microsoft Security Update Guide
             fixed builds for CVE-2026-145705 (HTTP.sys) and CVE-2026-105519 (IIS path equivalence).
             That part is build/KB evidence only: no indicators have been published for those two CVEs.
  COMPROMISE IIS W3C + HTTP.sys HTTPERR logs, Temporary ASP.NET Files compile artefacts, known dropped files,
             new web scripts, w3wp.exe child processes (Security 4688 / Sysmon 1), live processes and
             connections to published C2 addresses. Indicators: Huntress, Field Effect, Searchlight Cyber
             (as published to 11 Dec 2026), the Huntress threat-intel CSV and Cisco Talos, plus indicators and
             lessons from Austin Technology incident response (payload classes, failed-stager persistence
             names, evidence that patching removes). All indicators sit in one block below the parameters.

  PatchVerdict       PATCHED | PATCHED_REBOOT_PENDING | VULNERABLE | NO_FIX_LISTED | UNKNOWN | NOT_APPLICABLE_NO_IIS
  OsCveVerdict       PATCHED | PATCHED_HOTPATCH | PATCHED_REBOOT_PENDING | VULNERABLE | REVIEW | UNKNOWN
  CompromiseVerdict  INDICATORS_FOUND | ATTEMPTS_REACHED_ASPNET | ATTEMPTS_ONLY | REVIEW | NO_EVIDENCE_FOUND

  Output     a short readable summary, then one "SUMMARY:" line for RMM use, then the full report as JSON.

  Exit code  0 patched and nothing found
             1 INDICATORS_FOUND  -> do not reboot, isolate, preserve evidence
             2 not patched: .NET patch state, or an OS-level December IIS/HTTP.sys CVE
             3 patched, but exploit attempts or review items found

  NO_EVIDENCE_FOUND is not a clean bill of health: payloads can run purely in memory, logs may be missing
  (see CoverageGaps in the output) and a stolen machineKey survives patching.

.PARAMETER Since
  UTC date to hunt from. Default 2026-12-07 (first in-the-wild exploitation was recorded 8 Dec 2026 UTC).
.PARAMETER MaxLogMinutes
  Time budget for the log scan. Newest logs are read first; skipped files are reported as a coverage gap.
.PARAMETER PatchField / CompromiseField / SummaryField
  Optional NinjaOne custom field names to write the verdicts / one-line summary to (Ninja-Property-Set).
  Can also be supplied as script variables (env:nemesiisPatchField, env:nemesiisCompromiseField, env:nemesiisSummaryField).
.PARAMETER OutFile
  Optional path to save the full JSON report on the host.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-07',
    [int]$MaxLogMinutes = 10,
    [string]$PatchField = $env:nemesiisPatchField,
    [string]$CompromiseField = $env:nemesiisCompromiseField,
    [string]$SummaryField = $env:nemesiisSummaryField,
    [string]$OutFile
)

# A 32-bit host sees redirected registry keys and no inetsrv\config: rerun as 64-bit.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess -and $PSCommandPath) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath,
                 '-Since', $Since.ToString('s'), '-MaxLogMinutes', $MaxLogMinutes)
    foreach ($n in 'PatchField', 'CompromiseField', 'SummaryField', 'OutFile') {
        $val = Get-Variable -Name $n -ValueOnly
        if ($val) { $argList += "-$n"; $argList += $val }
    }
    & "$env:WINDIR\sysnative\WindowsPowerShell\v1.0\powershell.exe" @argList
    exit $LASTEXITCODE
}


$ErrorActionPreference = 'Continue'
$sinceUtc = [datetime]::SpecifyKind($Since, [DateTimeKind]::Utc)
$gaps     = New-Object System.Collections.Generic.List[string]
$strong   = New-Object System.Collections.Generic.List[string]   # evidence that code ran / attacker tooling
$review   = New-Object System.Collections.Generic.List[string]   # needs a human look, not proof

# ================================================================ indicators
# Everything attacker-specific lives here. Update this block when new indicators are published.
# Sources: Huntress (blog and threat-intel CSV), Field Effect, Searchlight Cyber and Cisco Talos as published to
# 11 Dec 2026, plus what Austin Technology saw in its own incident response.
# Entries marked (regex) are regular-expression fragments.
$ioc = @{
    # SHA-256 of published payloads (Huntress CSV, Cisco Talos). Matched on file content, not file name.
    Hashes = @(
        '0d3f761873a729132988c52770e8aa379724e582bf37fc917c07e05bed1a7fa3'
        '1a7e72ba208a6bf250530ff5b7796fda7aa23fb7db9ddcde0f894675b48529c0'
        '1e2d3265e4b6eb47f79a5b0aa7c81e809aece78f302b328054dce44be4e11e96'
        '252e15d1ecbe64f51a634a0ce8903021c7c46ac0cae695f6dd86f298da064541'
        '29034afdc04c9ba19b0c14c4f62ac3adecebd161366f4dcb511f170b47bc4faa'
        '2d21e9a8eb5c3ce00c1e24486c2553aedc05797c79b63dd7be259a5f1aa063ef'
        '30f1d6969e87afd2412be26dcd1bf2327345a76f718c40bddd5691f6123d28a2'
        '3759c83512fb5e5012177285393a5ddcc3b221ca426373da997d5dd7dc029adb'
        '5ca0e85ccae777ee3e0ffcf3588bc7fe03229753f4e9e49331426ef7a28c1257'
        '74e4899e69fefb32e1655dc637601fbd5b9902cc8e302d437e872017d8ddff09'
        '7ae476e5512cfc5a1b8e43047ffd4e9d04b0e5d4ba80db5e1c0f3c99f655ebfe'
        '8f88e784da8eb0a402c5f4ff9acd384803ed9b6de124f859ffb34863d486c1e4'
        '904f2ba6d5a4d7d1987170f87d21b6d8c2cb32dc17bb2a3576e168ea2fd6dbb9'
        '90a17fd47fe1042cd86ae32fba8d9a5ccdef6162578d9c384fe534112700fb64'
        '92e0ef107b8f1091b57d552075417d246cb2ece5abef48c85da58d63c4bb7bbd'
        '99d8cac47b4375cc521d625fdbb3ef80dd735fb0b698c79b5d43dac1fb974820'
        '9a8e9d587b570d4074f1c8317b163aa8d0c566efd88f294d9d85bc7776352a28'
        '9b37d451a5ff56a337a5398713326e98b07f70c672e3a1fd642dfc68a016d97b'
        'a07b4c8cb8c9703ea2a93e02f8e37c18b2c1ded8a01c35061abc8aafd6749636'
        'a50d9954c0a50e5804065a8165b18571048160200249766bfa2f75d03c8cb6d0'
        'b67e9477a0abebe0d9eafdb295c6f085dd8f003f368c138e5529f9e3e728ec6a'
        'dffb8d9dabf39a4c7acde03b7874cd697293aaa0526be7363fe3c68e1e72b764'
        'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41'
    )

    # Command-and-control addresses (Huntress, Field Effect). A live connection to one is strong evidence.
    C2Ips = @(
        '149.104.111.71', '132.243.175.158', '129.226.91.205', '38.102.85.181', '45.39.198.18', '179.43.175.22'
        '104.243.43.115', '149.56.17.168', '134.255.225.217', '180.71.194.241', '38.242.137.130', '59.96.60.100'
    )

    # Cisco Talos network indicators (10 Dec). An address match alone is a review lead, not proof of execution.
    LeadIps = @(
        '106.54.13.23', '113.44.130.39', '114.66.36.40', '115.231.176.128', '120.199.9.131', '130.12.182.25'
        '130.94.109.54', '132.243.175.158', '149.104.83.63', '154.66.106.155', '162.35.108.23', '179.43.175.22'
        '182.255.88.100', '189.105.65.64', '198.200.58.21', '200.125.32.10', '200.125.32.102', '203.91.76.102'
        '39.109.109.18', '45.39.198.18', '45.86.68.64', '47.97.197.89', '58.87.96.44', '70.34.206.199', '91.92.43.233'
    )

    # C2 and staging names, looked for in the DNS client cache (regex).
    C2Dns = @(
        '888317\.xyz', 'kaquanhao\.oss-cn-hongkong\.aliyuncs\.com', '45-39-198-18\.sslip\.io'
        '179\.43\.175\.22\.nip\.io', 'moneroocean', 'f1push-eino\.workers\.dev'
        'pub-9156483da38d45109355f96a7ae12cc1\.r2\.dev', 'ai4education\.me'
    )

    # File names of attacker tooling and loader output in the Temp folders (regex, whole name).
    DropNames = @(
        'o_\w{6}\.txt', 'nmx_.*\.txt', 'gp\.exe', 'svchost\.exe', 'nm-helper\.exe', 'nw\.exe', 'iis2\.exe'
        'finalnimagent\.exe', 'winsvc\.exe', 'v8agent\.exe', 'avkiller.*', 'zz_probe\.txt', 'xmrig.*', 'GodPotato.*'
        'PrintSpoofer.*', 'netsvc\.exe', 'netsrv\.exe', 'm15\.dll', 'agent-windows.*', 'Windows_Time_update\.exe'
        'winhost\.exe', 'm63\.exe', 'app_windows_amd64\.exe'
    )
    # Possible command output in Temp: worth a look, not proof (regex, whole name).
    DropNamesReview = @('KB\d+\.tmp', 'o', 'e', 'install\.ps1')

    # Process names of the same tooling (regex, without .exe).
    ProcessNames = @(
        'gp', 'nm-helper', 'nw', 'iis2', 'finalnimagent', 'winsvc', 'v8agent', 'xmrig.*', 'netsvc', 'netsrv'
        'winhost', 'm63', 'agent-windows.*', 'PrintSpoofer.*', 'GodPotato.*'
    )

    # Shells and recon tools that an IIS worker process (w3wp.exe) has no business starting (regex, without .exe).
    ShellNames = @(
        'cmd', 'powershell', 'pwsh', 'whoami', 'hostname', 'ipconfig', 'tasklist', 'netstat', 'net1?', 'systeminfo'
        'nltest', 'certutil', 'curl', 'bitsadmin', 'findstr', 'reg', 'rundll32', 'regsvr32', 'mshta', 'cscript'
        'wscript', 'route', 'quser', 'query', 'wmic', 'schtasks', 'sc', 'arp', 'nslookup', 'ping'
    )

    # Persistence that survives the patch.
    # Edge-named items: the Python backdoor Huntress reported on 10 Dec. The real Edge updater tasks are
    # MicrosoftEdgeUpdateTaskMachineCore / ...MachineUA; the backdoor uses a 4-hex suffix.
    # WinComponent / WinUpdate / WinWatchdog and winsvc.exe: what the PowerShell stager on one of our servers tried
    # to create. Defender blocked it there.
    StageFolder      = 'EdgeComponentStaging'
    ProgramDataItems = @('netsvc', 'winsvc.exe')
    StartupNames     = @('MicrosoftEdgeUpdate\.cmd', '[0-9a-f]{8}_svc\.cmd', 'WinComponent\.lnk')   # regex, whole name
    TaskNameAnywhere = '^MicrosoftEdgeUpdateTask[0-9a-f]{4}$'
    TaskNamesAtRoot  = '^(WinComponent|WinUpdate|WinWatchdog)$'
    RunValue         = 'WinComponent'

    # Keyed web shells (Huntress, 10 Dec). Matched at any date: shells in this campaign were timestomped.
    KeyedShell = '^_vti_[0-9a-f]{6}\.aspx$'

    # A Defender detection whose resource matches one of these is on an exploit artefact (regex).
    DefenderResources = @(
        'Temporary ASP\.NET Files', '\\inetpub\\', 'winsvc\.exe', 'WinWatchdog', 'WinComponent', 'EdgeComponentStaging'
    )
}
$rxDropStrong = '^(' + ($ioc.DropNames -join '|') + ')$'
$rxDropReview = '^(' + ($ioc.DropNamesReview -join '|') + ')$'
$rxProcess    = '^(' + ($ioc.ProcessNames -join '|') + ')\.exe$'
$rxChild      = '\\(' + ($ioc.ShellNames -join '|') + ')\.exe$'
$rxStartup    = '^(' + ($ioc.StartupNames -join '|') + ')$'
$rxIocDns     = $ioc.C2Dns -join '|'
$rxDefender   = $ioc.DefenderResources -join '|'

# ================================================================ functions
function Get-FixedBuild([version]$v, [int]$osBuild) {
    # Rows per OS build: .NET 3.5 (CLR2), 4.6.2-4.7.2, 4.8, 4.8.1. No row = no fix listed (2012 R2, unknown builds).
    $row = switch ($osBuild) {
        14393 { '2.0.50727.8990', '4.7.4152.0', '4.8.4813.0', '' }
        17763 { '2.0.50727.9077', '4.7.4152.0', '4.8.4813.0', '' }
        { $_ -in 19044, 19045, 20348 } { '2.0.50727.9192', '', '4.8.4813.0', '4.8.9366.0' }
        { $_ -in 22631, 26100, 26200, 28000 } { '2.0.50727.9192', '', '', '4.8.9366.0' }
        26300 { '2.0.50727.9192', '', '', '4.8.10011.0' }
    }
    $i = if ($v.Major -eq 2) { 0 } elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { 1 } elseif ($v.Major -eq 4 -and $v.Minor -eq 8) {
        if ($v.Build -lt 9000) { 2 } elseif ($v.Build -lt 10000 -or $osBuild -eq 26300) { 3 } }
    if ($row -and $null -ne $i -and $row[$i]) { $row[$i] } else { $null }
}

function Get-OsCveRow([int]$osBuild, [bool]$isServer) {
    # Microsoft Security Update Guide fixed builds, retrieved 2026-12-11. A $null CVE
    # block means the advisory does not list this OS build (not cleared, not "unaffected").
    $rows = @{
        14393 = @{ Name = 'Windows Server 2016 / Windows 10 1607'; C145705 = $null
                   C105519 = @{ Fixed = '10.0.14393.9784'; Kb = 'KB5143581'; HotFixed = $null; HotKb = $null } }
        17763 = @{ Name = 'Windows Server 2019 / Windows 10 1809'
                   C145705 = @{ Fixed = '10.0.17763.9623'; Kb = 'KB5134640'; HotFixed = $null; HotKb = $null }
                   C105519 = @{ Fixed = '10.0.17763.9625'; Kb = 'KB5143582'; HotFixed = $null; HotKb = $null } }
        19044 = @{ Name = 'Windows 10 21H2'
                   C145705 = @{ Fixed = '10.0.19044.7940'; Kb = 'KB5134642'; HotFixed = $null; HotKb = $null }
                   C105519 = @{ Fixed = '10.0.19044.7943'; Kb = 'KB5143583'; HotFixed = $null; HotKb = $null } }
        19045 = @{ Name = 'Windows 10 22H2'
                   C145705 = @{ Fixed = '10.0.19045.7940'; Kb = 'KB5134642'; HotFixed = $null; HotKb = $null }
                   C105519 = @{ Fixed = '10.0.19045.7943'; Kb = 'KB5143583'; HotFixed = $null; HotKb = $null } }
        20348 = @{ Name = 'Windows Server 2022'
                   C145705 = @{ Fixed = '10.0.20348.6016'; Kb = 'KB5133464'; HotFixed = $null; HotKb = $null }
                   C105519 = @{ Fixed = '10.0.20348.6019'; Kb = 'KB5143584'; HotFixed = $null; HotKb = $null } }
        26100 = if ($isServer) { @{ Name = 'Windows Server 2025'
                   C145705 = @{ Fixed = '10.0.26100.34029'; Kb = 'KB5134635'; HotFixed = '10.0.26100.33917'; HotKb = 'KB5134633', 'KB5143588' }
                   C105519 = @{ Fixed = '10.0.26100.34034'; Kb = 'KB5143580'; HotFixed = '10.0.26100.33922'; HotKb = 'KB5143588' } }
                 } else { @{ Name = 'Windows 11 24H2'
                   C145705 = @{ Fixed = '10.0.26100.10248'; Kb = 'KB5135566'; HotFixed = '10.0.26100.10185'; HotKb = 'KB5135659', 'KB5143587' }
                   C105519 = @{ Fixed = '10.0.26100.10251'; Kb = 'KB5143579'; HotFixed = '10.0.26100.10187'; HotKb = 'KB5143587' } } }
        26200 = @{ Name = 'Windows 11 25H2'
                   C145705 = @{ Fixed = '10.0.26200.10248'; Kb = 'KB5135566'; HotFixed = '10.0.26200.10185'; HotKb = 'KB5135659', 'KB5143587' }
                   C105519 = @{ Fixed = '10.0.26200.10251'; Kb = 'KB5143579'; HotFixed = '10.0.26200.10187'; HotKb = 'KB5143587' } }
        26300 = @{ Name = 'Windows 11 26H2'
                   C145705 = @{ Fixed = '10.0.26300.10248'; Kb = 'KB5135566'; HotFixed = '10.0.26300.10185'; HotKb = 'KB5135659', 'KB5143587' }
                   C105519 = @{ Fixed = '10.0.26300.10251'; Kb = 'KB5143579'; HotFixed = '10.0.26300.10187'; HotKb = 'KB5143587' } }
        28000 = @{ Name = 'Windows 11 26H1'
                   C145705 = @{ Fixed = '10.0.28000.3779'; Kb = 'KB5135564'; HotFixed = $null; HotKb = $null }
                   C105519 = @{ Fixed = '10.0.28000.3782'; Kb = 'KB5143578'; HotFixed = $null; HotKb = $null } }
    }
    if ($rows.ContainsKey($osBuild)) { $rows[$osBuild] } else { $null }
}

function Get-OsCveStatus($cveBlock, [version]$osVersion, [string[]]$installedKb, [bool]$rebootPending, [string]$cve) {
    $out = [ordered]@{ Cve = $cve; Status = 'UNKNOWN'; FixedBuild = $null; Kb = $null; Detail = $null }
    if (-not $cveBlock) {
        $out.Status = 'NOT_LISTED_IN_ADVISORY'
        $out.Detail = 'The vendor advisory has no fixed build for this OS build; treat as not cleared.'
        return [pscustomobject]$out
    }
    $out.FixedBuild = $cveBlock.Fixed
    $out.Kb = $cveBlock.Kb
    $fixed = [version]$cveBlock.Fixed
    if ($osVersion -ge $fixed) {
        if ($rebootPending) {
            $out.Status = 'PATCHED_REBOOT_PENDING'
            $out.Detail = "Build $osVersion is at or above $($cveBlock.Fixed) ($($cveBlock.Kb)) but a restart is pending."
        } else {
            $out.Status = 'PATCHED'
            $out.Detail = "Build $osVersion is at or above $($cveBlock.Fixed) ($($cveBlock.Kb))."
        }
        return [pscustomobject]$out
    }
    # HotKb may list a later cumulative hotpatch as well: a host that went straight to it never lists the earlier KB.
    $hotKb = @($cveBlock.HotKb | Where-Object { $_ -and $installedKb -contains $_ })
    if ($cveBlock.HotFixed -and $hotKb -and $osVersion -ge [version]$cveBlock.HotFixed) {
        $out.Status = 'PATCHED_HOTPATCH'
        $out.Detail = "Hotpatch $($hotKb -join ', ') installed; build $osVersion is at or above $($cveBlock.HotFixed)."
        return [pscustomobject]$out
    }
    $out.Status = 'VULNERABLE'
    $out.Detail = "Build $osVersion is below vendor fixed build $($cveBlock.Fixed) ($($cveBlock.Kb))."
    [pscustomobject]$out
}

# Hashes files against the published payload hashes in the indicator block. Bounded (256 files, 32 MB each,
# 256 MB in total) so a busy Temp folder cannot stall an RMM run. Samples are never fetched.
function Find-KnownPayload($files, $known, $gaps) {
    $remaining = 256MB; $checked = 0; $skipped = 0
    foreach ($file in @($files | Sort-Object LastWriteTimeUtc -Descending)) {
        $isLink = $file.Attributes -band [IO.FileAttributes]::ReparsePoint
        if ($isLink -or $file.Length -gt 32MB -or $file.Length -gt $remaining -or $checked -ge 256) { $skipped++; continue }
        $remaining -= $file.Length; $checked++
        try {
            $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            if (-not $digest) { $skipped++ }
            elseif ($known -contains $digest) { [pscustomobject]@{ Path = $file.FullName; SHA256 = $digest } }
        } catch { $skipped++ }
    }
    if ($skipped) { $gaps.Add("Payload SHA256 check skipped $skipped recent file(s): scan limits, reparse point, or read failure") }
}

function Get-OsCveVerdict($statuses) {
    $s = @($statuses)
    if ($s -contains 'VULNERABLE') { return 'VULNERABLE' }
    if ($s -contains 'UNKNOWN') { return 'UNKNOWN' }
    if ($s -contains 'PATCHED_REBOOT_PENDING') { return 'PATCHED_REBOOT_PENDING' }
    if ($s -contains 'NOT_LISTED_IN_ADVISORY') { return 'REVIEW' }
    'PATCHED'
}

$rxOpt  = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
# C1 characters are written as \x85 etc, never as \u0085: a copy tool that decoded those escapes once turned the
# character classes into negated ones and every request scored HIGH. The self-test below catches that.
# Logs are read byte-for-byte (Latin-1) so both UTF-8 and ANSI logs can be judged; see Get-RequestSeverity.
$latin1  = [Text.Encoding]::GetEncoding(28591)
# Cheap first pass over every log line. Real IIS logs often show U+2028 as '?' and typographic quotes as '"',
# so the VB keywords and the WinSxS carrier path matter more than the Unicode characters.
$rxPre   = New-Object regex ('winsxs|nemesiis|shared.{1,9}sub|#.{0,3}if.{1,3}\w+=|%e2%80%(a8|a9|9c|9d)|%ef%bc%82|%(93|94|85|c2%85)|%u(2028|2029|201c|201d|ff02|0022|0085)|\u00e2\x80|\u00ef\u00bc|\u00c3\u00a2|[\x85\x93\x94\u2028\u2029\u201c\u201d\uff02]|[/\\]\.{3,}[/\\]|%2e%2e%2e|%25(e2|u2|2e|22|9|ef)|(%22|")[\s+%20]*,[\s+%20]*\d', $rxOpt)
$rxPct   = New-Object regex ('%([0-9a-f]{2})', $rxOpt)
$rxPctU  = New-Object regex ('%u([0-9a-f]{4})', $rxOpt)
$rxSep   = New-Object regex ('[\u2028\u2029\x85]|\u00e2\u20ac[\u00a8\u00a9]|\u00c2\u2026', $rxOpt)
$rxQuote = New-Object regex ('[\u201c\u201d\uff02\x93\x94]|\u00e2\u20ac[\u0153\x9d]', $rxOpt)
$rxVbNew = New-Object regex ('shared\s+sub\s+new', $rxOpt)
$rxVbDir = New-Object regex ('#\s*(if\s+\w+\s*=|const\s+\w+\s*=|end\s*if|end\s+externalsource|externalsource)', $rxOpt)
$rxDots  = New-Object regex ('[/\\]\.{3,}\s*[/\\]', $rxOpt)
$rxMark  = New-Object regex ('nemesiis-(rce|cmd)|__nemesiis|x-nemesiis|"nemesiis-r"', $rxOpt)
# Microsoft's Azure WAF rule in one line: quote , digits ) line-break  -- the #ExternalSource breakout itself.
$rxBreak = New-Object regex ('(?:["\u201c\u201d\uff02\x93\x94]|\u00e2\u20ac[\u0153\x9d])\s*[,\uff0c]\s*[\d\uff10-\uff19]+[a-z%&]{0,2}\s*[)\uff09]\s*(?:[\x00\r\n\x85\u2028\u2029]|\u00c2\u2026|\u00e2\u20ac[\u00a8\u00a9])', $rxOpt)

function Test-ExploitText([string]$d) {
    $winsxs = $d.IndexOf('winsxs', [StringComparison]::OrdinalIgnoreCase) -ge 0
    $sep = $rxSep.IsMatch($d); $quote = $rxQuote.IsMatch($d); $dots = $rxDots.IsMatch($d)
    if ($rxMark.IsMatch($d) -or $rxVbNew.IsMatch($d) -or $rxBreak.IsMatch($d) -or ($sep -and $quote) -or
        ($rxVbDir.IsMatch($d) -and ($sep -or $dots -or $winsxs)) -or ($quote -and $dots) -or
        ($winsxs -and ($dots -or $sep -or $quote -or $d.IndexOf('aspnet_webadmin', [StringComparison]::OrdinalIgnoreCase) -ge 0))) { return 'HIGH' }
    if ($sep -or $quote -or $dots -or $winsxs) { return 'LOW' }
    return $null
}

function Get-RequestSeverity([string]$uri) {
    # Returns HIGH, LOW or $null for one request URI (W3C stem+query, or HTTPERR cs-uri) read as Latin-1.
    # Percent-decodes twice at byte level, then judges the bytes both as ANSI and as UTF-8.
    $d = $uri.Replace('+', ' ')
    for ($i = 0; $i -lt 2; $i++) { $d = $rxPct.Replace($d, { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) }) }
    $views = @($d)
    try { $u = [Text.Encoding]::UTF8.GetString($latin1.GetBytes($d)); if ($u -ne $d) { $views += $u } } catch { }
    $best = $null
    foreach ($v in $views) {
        $v = $rxPctU.Replace($v, { param($m) [string][char][Convert]::ToInt32($m.Groups[1].Value, 16) })
        $s = Test-ExploitText $v
        if ($s -eq 'HIGH') { return 'HIGH' }
        if ($s) { $best = $s }
    }
    $best
}

function Get-PayloadClass([string]$t) {
    # What an injected page does, worst first. Works on a log URI or a .compiled file; the classes are the ones
    # met in incident response and vendor reporting: command execution, in-memory loaders, web shell drops,
    # machine-key theft, file reads and liveness markers.
    if ($t -match 'WScript\.Shell|Process\.Start|Diagnostics\.Process|CreateObject|\.Exec\(|\.Run\(') { return 'COMMAND' }
    if ($t -match 'Assembly\.Load|FromBase64String') { return 'LOADER' }
    if ($t -match 'WriteAllText|WriteAllBytes|File\.Create|StreamWriter|\.SaveAs\(') { return 'FILE_WRITE' }
    if ($t -match 's_autogenKeys|MachineKeySection|GetApplicationConfig|MachineKey\.Encode|ValidationKey|DecryptionKey') { return 'KEY_THEFT' }
    if ($t -match 'ReadAllText|ReadAllBytes|GetFiles|GetDirectories|AppDomainAppPath|ConnectionStrings|AppSettings') { return 'FILE_READ' }
    if ($t -match 'X-VulTriggered|X-Marker|X-NemesIIS|NEMESIIS|hackedhacked|MachineName|\.Headers\(') { return 'MARKER' }
    'OTHER'
}
function Join-ClassCount($items) { @($items | Group-Object Class | Sort-Object Count -Descending | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ' }

function Search-ExploitLog($files, [int]$budgetMinutes) {
    # Streams each log (shared read: IIS keeps today's file open) and returns counts plus the HIGH records.
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $hits = New-Object System.Collections.Generic.List[object]
    $res = [ordered]@{ FilesScanned = 0; FilesSkipped = 0; FilesUnreadable = 0; Lines = 0; High = 0; Low = 0; Hits = @() }
    foreach ($f in $files) {
        if ($sw.Elapsed.TotalMinutes -ge $budgetMinutes) { $res.FilesSkipped++; continue }
        $fs = $null; $sr = $null; $fields = $null
        try {
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $sr = New-Object IO.StreamReader($fs, $latin1, $false)
            while ($null -ne ($line = $sr.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq [char]0xEF -and $line.Length -gt 3 -and $line[1] -eq [char]0xBB) { $line = $line.Substring(3) }   # UTF-8 BOM, also after a mid-file restart
                if ($line[0] -eq '#') { if ($line.StartsWith('#Fields:')) { $fields = $line.Substring(8).Trim().Split(' ') }; continue }
                $res.Lines++
                if (-not $rxPre.IsMatch($line)) { continue }
                $rec = @{}; $p = $line.Split(' ')
                if ($fields -and $p.Count -eq $fields.Count) { for ($i = 0; $i -lt $fields.Count; $i++) { $rec[$fields[$i]] = $p[$i] } }
                $isErr = $rec.ContainsKey('cs-uri') -or $rec.ContainsKey('s-reason')
                # Judge the URI only (a scanner's User-Agent must not count); whole line if the layout is unknown.
                $uri = if ($rec.ContainsKey('cs-uri-stem')) { "$($rec['cs-uri-stem'])?$($rec['cs-uri-query'])" } elseif ($rec.ContainsKey('cs-uri')) { $rec['cs-uri'] } else { $line }
                $sev = Get-RequestSeverity $uri
                if ($sev -eq 'LOW') { $res.Low++ }
                if ($sev -ne 'HIGH') { continue }
                $res.High++
                # Keep every answered request (they decide the verdict); cap only the rejected ones.
                if ($hits.Count -lt 5000 -or ($rec['sc-status'] -in '200', '500' -and $hits.Count -lt 50000)) {
                    $hits.Add([pscustomobject]@{
                        Utc = "$($rec['date']) $($rec['time'])"; ClientIp = $rec['c-ip']; Method = $rec['cs-method']
                        Status = $rec['sc-status']; SubStatus = $rec['sc-substatus']; TimeTakenMs = $rec['time-taken']
                        Source = if ($isErr) { 'HTTPERR' } else { 'W3C' }; File = $f.Name; Class = Get-PayloadClass $uri
                        Uri = Limit-Text ([Text.Encoding]::UTF8.GetString($latin1.GetBytes($uri))) 400 })
                }
            }
            $res.FilesScanned++
        } catch { $res.FilesUnreadable++ }
        finally { if ($sr) { $sr.Dispose() }; if ($fs) { $fs.Dispose() } }
    }
    $res.Hits = $hits.ToArray()
    [pscustomobject]$res
}

function Expand-ConfigPath([string]$p) { [Environment]::ExpandEnvironmentVariables($p).TrimEnd('\') }
function Limit-Text([string]$s, [int]$n) { if ($s.Length -gt $n) { $s.Substring(0, $n) + '...' } else { $s } }
function Join-Short($items) { Limit-Text ($items -join '; ') 300 }
function Format-Utc([datetime]$t) { $t.ToUniversalTime().ToString('s') }
function Format-FileLine($f) { "$($f.LastWriteTimeUtc.ToString('s')) $($f.FullName) ($($f.Length) bytes)" }
function Get-EventsSince([string]$log, [int[]]$ids, [int]$max) {
    $filter = @{ LogName = $log; Id = $ids; StartTime = $sinceUtc.ToLocalTime() }
    Get-WinEvent -FilterHashtable $filter -MaxEvents $max -ErrorAction SilentlyContinue
}

# ================================================================ host and patch status
$nt     = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build  = [int]$nt.CurrentBuildNumber
$osCim  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$w3svc  = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
$svc    = Get-Service W3SVC -ErrorAction SilentlyContinue
$comp   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
$aspnet = @('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility' | Where-Object { $comp.$_ -eq 1 })

$identity = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$admin    = $identity.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { $gaps.Add('Not elevated: registry, Security log and Temp folders may be unreadable') }

# --- .NET Framework: every System.Web.dll against the fixed build (CVE-2026-142748)
$dllPaths = "$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll",
            "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
            "$env:WINDIR\assembly\GAC_*\System.Web\*\System.Web.dll"
$dlls = @(foreach ($f in Get-ChildItem $dllPaths -ErrorAction SilentlyContinue) {
    $vi  = $f.VersionInfo
    $v   = [version]"$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
    $min = Get-FixedBuild $v $build
    $status = if (-not $min) { 'NO_FIX_LISTED' } elseif ($v -ge [version]$min) { 'PATCHED' } else { 'VULNERABLE' }
    [pscustomobject]@{ Path = $f.FullName; Version = "$v"; FixedIn = $min; Status = $status }
})
$cbs    = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion'
$reboot = (Test-Path "$cbs\Component Based Servicing\RebootPending") -or
          (Test-Path "$cbs\WindowsUpdate\Auto Update\RebootRequired")
$boot   = if ($osCim) { (Format-Utc $osCim.LastBootUpTime) + 'Z' } else { $null }

$patchVerdict = if (-not $w3svc) { 'NOT_APPLICABLE_NO_IIS' }
    elseif (-not $build -or -not $dlls) { 'UNKNOWN' }
    elseif ($dlls.Status -contains 'VULNERABLE') { 'VULNERABLE' }
    elseif ($dlls.Status -contains 'NO_FIX_LISTED') { 'NO_FIX_LISTED' }
    elseif ($reboot) { 'PATCHED_REBOOT_PENDING' }
    else { 'PATCHED' }

# --- Windows: OS build and hotpatch KBs against the fixed builds (CVE-2026-145705, CVE-2026-105519)
# Build/KB evidence only: no indicators have been published for these two.
$isServer = "$($nt.ProductName)" -match 'Server' -or "$($nt.InstallationType)" -match 'Server'
$osRow    = Get-OsCveRow $build $isServer
$ubrNum   = 0
$ubrKnown = [int]::TryParse("$($nt.UBR)", [ref]$ubrNum)
$osVer    = [version]"10.0.$build.$ubrNum"
$osKbs    = @(try { Get-HotFix -ErrorAction Stop | ForEach-Object { $_.HotFixID } }
              catch { $gaps.Add("Get-HotFix failed ($($_.Exception.Message)): hotpatch KBs may not be recognised") })

# Build 26100 is both Windows 11 24H2 and Server 2025, with different fixed builds: refuse to guess which.
$identityUnread = $build -le 0 -or -not $ubrKnown -or
                  ($build -eq 26100 -and -not $nt.ProductName -and -not $nt.InstallationType)
$osCves = @(foreach ($cve in 'CVE-2026-145705', 'CVE-2026-105519') {
    if ($identityUnread) {
        [pscustomobject]@{ Cve = $cve; Status = 'UNKNOWN'; FixedBuild = $null; Kb = $null
            Detail = 'OS build, revision, or required product identity could not be read.' }
    } else {
        $block = if ($osRow) { $osRow["C$($cve.Substring(9))"] } else { $null }
        Get-OsCveStatus $block $osVer $osKbs $reboot $cve
    }
})
if (-not $w3svc) {
    foreach ($c in $osCves) {
        if ($c.Cve -eq 'CVE-2026-105519' -and $c.Status -notin 'PATCHED', 'PATCHED_HOTPATCH') {
            $c.Status = 'NOT_APPLICABLE_NO_IIS'
            $c.Detail = 'IIS is not installed, so CVE-2026-105519 has no attack surface here; the OS update is still recommended.'
        }
    }
}
$osCveVerdict = Get-OsCveVerdict @($osCves | ForEach-Object { $_.Status })

$report = [ordered]@{
    Host              = $env:COMPUTERNAME
    TimestampUtc      = (Format-Utc (Get-Date)) + 'Z'
    OS                = "$(if ($osCim) { $osCim.Caption } else { $nt.ProductName }) build $build.$($nt.UBR)"
    LastBootUtc       = $boot
    SinceUtc          = $sinceUtc.ToString('s') + 'Z'
    PatchVerdict      = $patchVerdict
    OsCveVerdict      = $osCveVerdict
    OsCves            = @($osCves)
    VendorTableDate   = '2026-12-11'
    CompromiseVerdict = $null
    W3SVC             = if (-not $w3svc) { $null } elseif ($svc) { "$($svc.Status)" } else { 'UNREADABLE' }
    AspNetComponents  = $aspnet -join ','
    RebootPending     = $reboot
    SystemWeb         = $dlls
}

# ================================================================ compromise checks (only when IIS is installed)
if (-not $w3svc) {
    $report.CompromiseVerdict = 'NO_EVIDENCE_FOUND'
} else {
    # ------------------------------------------------------------ IIS config: log folders and web roots
    $logDirs = @("$env:SystemDrive\inetpub\logs\LogFiles")
    $roots   = @("$env:SystemDrive\inetpub\wwwroot")
    $aspnetPipeline = $null
    try {
        $ahPath = "$env:WINDIR\System32\inetsrv\config\applicationHost.config"
        $ah = [xml](Get-Content -LiteralPath $ahPath -Raw -ErrorAction Stop)
        foreach ($n in $ah.SelectNodes('//logFile[@directory] | //centralW3CLogFile[@directory]')) {
            $logDirs += Expand-ConfigPath $n.GetAttribute('directory')
        }
        foreach ($n in $ah.SelectNodes('//sites/site/application/virtualDirectory[@physicalPath]')) {
            $roots += Expand-ConfigPath $n.GetAttribute('physicalPath')
        }
        # Classic ASP.NET is in the IIS pipeline only via the ManagedEngine global module (integrated mode) or an
        # aspnet_isapi.dll handler (classic mode). Without either, an exploit request cannot reach the compiler.
        $managed = $ah.SelectNodes('//globalModules/add[starts-with(@name,"ManagedEngine")]').Count
        $isapi   = $ah.SelectNodes('//handlers/add[@scriptProcessor]') |
            Where-Object { $_.GetAttribute('scriptProcessor') -match 'aspnet_isapi\.dll' }
        $aspnetPipeline = [bool]($managed -or $isapi)
    } catch {
        $gaps.Add("applicationHost.config unreadable ($($_.Exception.Message)): only default log and web-root paths checked")
    }
    $errDir = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue).ErrorLoggingDir
    $errDir = if ($errDir) { Join-Path (Expand-ConfigPath $errDir) 'HTTPERR' } else { "$env:WINDIR\System32\LogFiles\HTTPERR" }

    # Local paths only: never authenticate to a share named in IIS config.
    $isLocal = { $_ -and $_ -notlike '\\*' }
    $logDirs = @($logDirs | Where-Object $isLocal | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $roots   = @($roots | Where-Object $isLocal | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    # Drop web roots that sit inside another web root, so no file is walked twice.
    $roots   = @(foreach ($r in $roots) {
        $parent = $roots | Where-Object { $_ -ne $r -and $r.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }
        if (-not $parent) { $r }
    })

    # ------------------------------------------------------------ 1. request logs
    $isRecent = { $_.LastWriteTimeUtc -ge $sinceUtc }
    $w3cFiles = @(if ($logDirs) {
        Get-ChildItem -LiteralPath $logDirs -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object $isRecent
    })
    $errFiles = @(if (Test-Path -LiteralPath $errDir) {
        Get-ChildItem -LiteralPath $errDir -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object $isRecent
    })

    # Self-test. One of our runs used a copy whose \u0085-style escapes had been decoded in transit: every request
    # then scored HIGH (68,515 on a server with one real exploit request). Two ordinary URLs must score nothing and
    # one real exploit URL must score HIGH, or the logs are not scanned at all.
    $exploitUrl   = '/:%E2%80%9D,1)%E2%80%A8Shared+Sub+New%E2%80%A8/.../Windows/WinSxS/' +
                    'x86_netfx4-aspnet_webadmin_b03f5f7f11d50a3a_4.0.15806.0_none_ef6ed2fb18694515/default.aspx?x'
    $classifierOk = -not (Get-RequestSeverity '/RDWeb/Pages/en-US/login.aspx?-') -and
                    -not (Get-RequestSeverity '/test?-') -and
                    (Get-RequestSeverity $exploitUrl) -eq 'HIGH'
    if (-not $classifierOk) {
        $gaps.Add('Request classifier self-test failed: the script text was altered in transit (check how it was copied). Request logs were NOT scanned')
        $w3cFiles = @(); $errFiles = @()
    } else {
        if (-not $w3cFiles) { $gaps.Add('No IIS W3C logs since the start date (logging not installed, disabled, or stored elsewhere): request history is blind') }
        if (-not $errFiles) { $gaps.Add("No HTTPERR logs since the start date in $errDir") }
    }

    $scan = Search-ExploitLog @(@($errFiles) + @($w3cFiles) | Sort-Object LastWriteTimeUtc -Descending) $MaxLogMinutes
    if ($scan.FilesSkipped) { $gaps.Add("Log scan hit the $MaxLogMinutes minute budget: $($scan.FilesSkipped) older log file(s) not read (rerun with a larger -MaxLogMinutes)") }
    if ($scan.FilesUnreadable) { $gaps.Add("$($scan.FilesUnreadable) log file(s) could not be read") }
    $hits    = @($scan.Hits)
    $ordered = @($hits | Sort-Object Utc)

    # What the status code means for an exploit request:
    #   400 / 404  rejected, nothing compiled
    #   200        the injected page ran
    #   500        it may have reached the compiler - unless it is 500.19 (IIS could not load its config, before any
    #              handler runs) or classic ASP.NET is not in the pipeline at all (for example a PHP-only site)
    $ran        = @($hits | Where-Object { $_.Source -eq 'W3C' -and $_.Status -eq '200' } | Sort-Object Utc)
    $err500     = @($hits | Where-Object { $_.Source -eq 'W3C' -and $_.Status -eq '500' })
    $reached    = @($err500 | Where-Object { $_.SubStatus -ne '19' -and $aspnetPipeline -ne $false })
    $preHandler = $err500.Count - $reached.Count
    $report.AspNetInPipeline = if ($aspnetPipeline -eq $false) { $false } elseif ($aspnetPipeline) { $true } else { 'UNKNOWN' }
    if ($ran) {
        $strong.Add("$($ran.Count) exploit request(s) answered HTTP 200 ($(Join-ClassCount $ran)), first $($ran[0].Utc) UTC from $($ran[0].ClientIp)")
    }

    # Application log fallback: ASP.NET warning 1309 records the request path even when IIS logging is absent.
    # One of our servers had no IIS logging module at all; these events were its request history.
    $ev1309 = @(Get-EventsSince 'Application' 1309 5000 |
        Where-Object { $classifierOk -and $_.ProviderName -like 'ASP.NET*' -and (Get-RequestSeverity "$($_.Message)") -eq 'HIGH' } |
        Sort-Object TimeCreated)
    if ($ev1309) {
        $review.Add("$($ev1309.Count) ASP.NET event(s) 1309 carry an exploit-shaped request path, first $(Format-Utc $ev1309[0].TimeCreated) UTC: those requests reached ASP.NET")
    }

    $countByName = { "$($_.Name)=$($_.Count)" }
    $report.Requests = [ordered]@{
        LogFolders              = @($logDirs) + $errDir
        FilesScanned            = $scan.FilesScanned
        LinesScanned            = $scan.Lines
        ExploitRequests         = $scan.High
        WeakSignals             = $scan.Low
        Answered200             = $ran.Count
        Answered500             = $reached.Count
        Answered500BeforeAspNet = $preHandler
        Answered200ByClass      = Join-ClassCount $ran
        AspNetEvents1309        = $ev1309.Count
        FirstUtc                = if ($ordered) { $ordered[0].Utc } else { $null }
        LastUtc                 = if ($ordered) { $ordered[-1].Utc } else { $null }
        ByStatus                = @($hits | Group-Object Source, Status | Sort-Object Count -Descending | ForEach-Object $countByName)
        SourceIPs               = @($hits | Group-Object ClientIp | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object $countByName)
        Samples                 = @(@($ran | Select-Object -First 5) + @($reached | Select-Object -First 3) + @($ordered | Select-Object -First 2) | Select-Object -First 8)
    }

    # ------------------------------------------------------------ 2. compile artefacts
    # Each compiled page leaves <page>.<hash>.compiled whose virtualPath holds the request path, payload included.
    $tempDirs  = @(Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory -ErrorAction SilentlyContinue)
    $rxPayload = New-Object regex ('winsxs|aspnet_webadmin|shared\s+sub\s+new|nemesiis|\u2028|&#x2028;', $rxOpt)
    $compiled  = @(foreach ($t in $tempDirs) {
        Get-ChildItem -LiteralPath $t.FullName -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.compiled', '.vb' -and $_.LastWriteTimeUtc -ge $sinceUtc } |
            ForEach-Object {
                $text = try { [IO.File]::ReadAllText($_.FullName) } catch { '' }
                if ($rxPayload.IsMatch($text)) {
                    $vp = [regex]::Match($text, 'virtualPath="([^>]{0,600})').Groups[1].Value
                    [pscustomobject]@{
                        WrittenUtc      = $_.LastWriteTimeUtc.ToString('s')
                        File            = $_.FullName
                        Payload         = Limit-Text $vp 600
                        Class           = Get-PayloadClass $text
                        MachineKeyTheft = [bool]($text -match 'MachineKey|autogenKeys|ValidationKey|DecryptionKey')
                    }
                }
            }
    })
    if ($compiled) {
        $first = ($compiled | Sort-Object WrittenUtc)[0].WrittenUtc
        $strong.Add("$($compiled.Count) injected page(s) compiled by ASP.NET ($(Join-ClassCount $compiled)), first $first UTC")
    }

    # What the payloads did, from both the compiled pages and the requests answered 200.
    $ranAll   = @($compiled) + @($ran)
    $keyTheft = ($compiled | Where-Object { $_.MachineKeyTheft }) -or ($ranAll | Where-Object { $_.Class -eq 'KEY_THEFT' })
    if ($keyTheft) {
        # On the servers where we saw this, EDR raised nothing: the payload runs inside w3wp.exe and starts no process.
        $strong.Add('A payload read the ASP.NET machineKey: rotate machine keys after patching (ViewState forgery survives the patch). It starts no process, so process-based EDR does not see it')
    }
    if ($ranAll | Where-Object { $_.Class -in 'COMMAND', 'LOADER' }) {
        $strong.Add('A payload that runs operating-system commands or loads further code was executed: assume everything the application pool identity can read (web.config secrets, machine keys) is exposed')
    }
    if ($ranAll | Where-Object { $_.Class -eq 'FILE_WRITE' }) {
        $strong.Add('A payload that writes files was executed: look for web shells beyond the names this script knows')
    }
    # Seen on every host we patched: the .NET update and restart empty the compile cache, taking this evidence with it.
    if ($ran -and -not $compiled) {
        $gaps.Add('Exploit requests were answered HTTP 200 but no compile artefact remains: a .NET update, restart or antivirus quarantine removes them. Use a pre-patch snapshot or backup to see what ran')
    }
    $report.CompiledPayloads     = @($compiled | Sort-Object WrittenUtc | Select-Object -First 20)
    $report.CompiledPayloadCount = $compiled.Count

    # ------------------------------------------------------------ 3. dropped files
    $tempPaths = @("$env:WINDIR\Temp",
                   "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp",
                   "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp" | Where-Object { Test-Path -LiteralPath $_ })
    $sinceDate = { $_.LastWriteTimeUtc -ge $sinceUtc -or $_.CreationTimeUtc -ge $sinceUtc }
    $tempFiles = @(if ($tempPaths) {
        Get-ChildItem -LiteralPath $tempPaths -File -Force -ErrorAction SilentlyContinue | Where-Object $sinceDate
    })

    $drops       = @($tempFiles | Where-Object { $_.Name -match $rxDropStrong } | ForEach-Object { Format-FileLine $_ })
    $dropsReview = @($tempFiles | Where-Object { $_.Name -match $rxDropReview } | ForEach-Object { Format-FileLine $_ })
    if ($drops) { $strong.Add("$($drops.Count) known attacker file name(s) in Temp: $(Join-Short $drops)") }

    # %TEMP%\o and \e hold command output for one loader family; its wrapper appends NEMESIIS-END.
    $cmdOut = @($tempFiles |
        Where-Object { $_.Name -in 'o', 'e' -and $_.Length -lt 1MB } |
        Where-Object { try { [IO.File]::ReadAllText($_.FullName) -match 'NEMESIIS-END|ARTEX-P\d' } catch { $false } } |
        ForEach-Object { $_.FullName })
    if ($cmdOut) { $strong.Add("Attacker command output file(s) in Temp: $($cmdOut -join '; ')") }

    # The PowerShell stager we saw makes Temp\W<digits>\ for its download. On our server the download failed and
    # the folder stayed empty; with zoom.exe inside, the payload arrived.
    $stagerDirs = @(if ($tempPaths) {
        Get-ChildItem -LiteralPath $tempPaths -Directory -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match '^W\d{6,12}$' -and $_.CreationTimeUtc -ge $sinceUtc }
    })
    foreach ($d in $stagerDirs) {
        if (Test-Path -LiteralPath (Join-Path $d.FullName 'zoom.exe')) {
            $strong.Add("Stager payload present: $($d.FullName)\zoom.exe")
        } else {
            $review.Add("Stager working folder (W<digits>, created by a PowerShell stager we saw fail to download its payload): $($d.FullName)")
        }
    }
    if ($dropsReview) { $review.Add("$($dropsReview.Count) possible command-output file(s) in Temp: $(Join-Short $dropsReview)") }

    $report.DroppedFiles = @($drops) + @($dropsReview)
    $report.OtherNewTempExecutables = @($tempFiles |
        Where-Object { $_.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta)$' -and $_.Name -notmatch $rxDropStrong } |
        Select-Object -First 15 |
        ForEach-Object { "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName)" })

    # ------------------------------------------------------------ 4. web roots
    $webNew = @(); $webNewFiles = @(); $probe = @(); $cfgChanged = @(); $keyedShells = @()
    foreach ($r in $roots) {
        Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_.Name -match $ioc.KeyedShell) { $keyedShells += $_.FullName }   # any date, see the indicator block
            if ($_.LastWriteTimeUtc -lt $sinceUtc -and $_.CreationTimeUtc -lt $sinceUtc) { return }
            if ($_.Name -eq 'zz_probe.txt') {
                $probe += $_.FullName
            } elseif ($_.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|vbhtml|svc|soap|ascx|master)$') {
                $webNewFiles += $_
                $webNew += "$($_.LastWriteTimeUtc.ToString('s')) created $($_.CreationTimeUtc.ToString('s')) $($_.FullName)"
            } elseif ($_.Name -eq 'web.config') {
                $cfgChanged += "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName)"
            }
        }
    }
    if ($probe) { $strong.Add("zz_probe.txt (attacker write test) in web root: $($probe[0])") }
    if ($keyedShells) {
        $strong.Add("$($keyedShells.Count) keyed web shell file name(s) (_vti_<hex>.aspx) in web root; these survive patching: $(Join-Short $keyedShells)")
    }
    if ($webNew) {
        # On two of our servers every flagged page turned out to be RD Web Access, rewritten by the cumulative update.
        $rdWebNew = @($webNewFiles | Where-Object { $_.FullName -like "$env:WINDIR\Web\RDWeb\*" }).Count
        $rdNote   = if ($rdWebNew) { ". $rdWebNew are RD Web Access pages, which the December cumulative update rewrites: compare with the WinSxS copy before treating them as web shells" }
        $review.Add("$($webNew.Count) web script(s) created or changed since the start date (web shell check)$rdNote")
    }
    if ($cfgChanged) { $review.Add("$($cfgChanged.Count) web.config file(s) changed since the start date") }
    $report.WebRoots          = $roots
    $report.NewWebScripts     = @($webNew | Select-Object -First 25)
    $report.ChangedWebConfigs = @($cfgChanged | Select-Object -First 10)
    $report.KeyedWebShells    = @($keyedShells | Select-Object -First 25)

    # ------------------------------------------------------------ 5. persistence and known payload hashes
    # Names and their sources are in the indicator block.
    $profiles = "$env:SystemDrive\Users\*", "$env:WINDIR\ServiceProfiles\*",
                "$env:WINDIR\System32\config\systemprofile", "$env:WINDIR\SysWOW64\config\systemprofile"
    $stagePaths  = @($profiles | ForEach-Object { "$_\AppData\Local\Temp\$($ioc.StageFolder)" })
    $stagePaths += "$env:WINDIR\Temp\$($ioc.StageFolder)"
    $stagePaths += $ioc.ProgramDataItems | ForEach-Object { "$env:ProgramData\$_" }
    $startPaths  = @($profiles | ForEach-Object { "$_\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup\*" })
    $startPaths += "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\*"

    $persist  = @(Get-Item -Path $stagePaths -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
    $persist += @(Get-Item -Path $startPaths -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $rxStartup } |
        ForEach-Object { $_.FullName })

    $taskRoot = "$env:WINDIR\System32\Tasks"
    $persist += @(Get-ChildItem -LiteralPath $taskRoot -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $ioc.TaskNameAnywhere -or ($_.DirectoryName -eq $taskRoot -and $_.Name -match $ioc.TaskNamesAtRoot) } |
        ForEach-Object { "scheduled task $($_.Name)" })

    $runKeys  = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')
    $runKeys += @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue |
        ForEach-Object { "Registry::$($_.Name)\Software\Microsoft\Windows\CurrentVersion\Run" })
    foreach ($k in $runKeys) {
        $v = (Get-ItemProperty -Path $k -Name $ioc.RunValue -ErrorAction SilentlyContinue).($ioc.RunValue)
        if ($v) { $persist += "Run value $($ioc.RunValue) -> $v" }
    }
    if ($persist) { $strong.Add("$($persist.Count) known attacker persistence or staging item(s): $(Join-Short $persist)") }

    # Image File Execution Options debuggers. Not specific to this exploit: the ones EDR raised on one of our
    # servers during this incident turned out to date from 2023.
    $ifeoKey = 'Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $ifeo = @(Get-ChildItem "HKLM:\SOFTWARE\$ifeoKey", "HKLM:\SOFTWARE\WOW6432Node\$ifeoKey" -ErrorAction SilentlyContinue |
        ForEach-Object { $dbg = $_.GetValue('Debugger'); if ($dbg) { "$($_.PSChildName) -> $(Limit-Text "$dbg" 120)" } } |
        Sort-Object -Unique)
    if ($ifeo) {
        $review.Add("Image File Execution Options Debugger value(s): a backdoor technique that may predate this incident, so date it before attributing it: $(Join-Short $ifeo)")
    }
    $report.Persistence   = @($persist)
    $report.IfeoDebuggers = @($ifeo)

    $hashFiles  = @($tempFiles) + @($webNewFiles)
    $hashFiles += @(Get-ChildItem -LiteralPath "$env:ProgramData\netsvc" -File -Force -ErrorAction SilentlyContinue)
    $report.KnownPayloadMatches = @(Find-KnownPayload $hashFiles $ioc.Hashes $gaps)
    foreach ($hit in $report.KnownPayloadMatches) {
        $strong.Add("Published campaign payload (SHA256 $($hit.SHA256)): $($hit.Path)")
    }

    # ------------------------------------------------------------ 6. w3wp.exe child processes (4688 / Sysmon 1)
    $ts = $sinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $children = New-Object System.Collections.Generic.List[object]
    $compilerRuns = 0
    $procSource = @()
    $eventSources = @(
        @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName' },
        @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image' })
    # Event XPath has no contains() and compares case-sensitively, and the logged w3wp.exe path varies in case
    # (c:\windows\system32\... is common), so ask for each spelling, a few per query to stay under the filter limit.
    $w3wpPaths = @(foreach ($drv in $env:SystemDrive.ToUpper(), $env:SystemDrive.ToLower()) {
        foreach ($win in 'Windows', 'WINDOWS', 'windows') {
            foreach ($sys in 'System32', 'system32', 'SysWOW64', 'syswow64', 'SysWow64') { "$drv\$win\$sys\inetsrv\w3wp.exe" }
        }
    })
    foreach ($q in $eventSources) {
        $sinceFilter = "*[System[(EventID=$($q.Id)) and TimeCreated[@SystemTime>='$ts']]]"
        $any = Get-WinEvent -LogName $q.Log -FilterXPath $sinceFilter -MaxEvents 1 -ErrorAction SilentlyContinue
        if (-not $any) { continue }
        $procSource += $q.Log
        for ($i = 0; $i -lt $w3wpPaths.Count; $i += 6) {
            $batch = $w3wpPaths[$i..([Math]::Min($i + 5, $w3wpPaths.Count - 1))]
            $or    = ($batch | ForEach-Object { "Data[@Name='$($q.Parent)']='$_'" }) -join ' or '
            foreach ($e in @(Get-WinEvent -LogName $q.Log -FilterXPath "$sinceFilter and *[EventData[$or]]" -ErrorAction SilentlyContinue)) {
                $d = @{}
                foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $img = "$($d[$q.Image])"
                if ($img -match '\\(vbc|csc)\.exe$') {
                    $compilerRuns++
                } elseif ($img -match $rxChild) {
                    $children.Add([pscustomobject]@{
                        Utc         = Format-Utc $e.TimeCreated
                        Image       = $img
                        CommandLine = Limit-Text "$($d['CommandLine'])" 400
                        User        = "$($d['SubjectUserName'])$($d['User'])"
                    })
                }
            }
        }
    }
    # Process auditing was off on most servers we examined, so this gap is the common case, not the exception.
    if (-not $procSource) {
        $gaps.Add('No process-creation events (Security 4688 / Sysmon 1) since the start date: w3wp.exe child processes cannot be checked')
    } elseif ($procSource.Count -eq 1 -and $procSource[0] -eq 'Security' -and $build -lt 14393) {
        $gaps.Add('Security 4688 on this OS has no parent process name: w3wp.exe child processes cannot be checked from it')
    }
    if ($children.Count) {
        $c0 = @($children | Sort-Object Utc)[0]
        $strong.Add("$($children.Count) shell/recon process(es) started by w3wp.exe, first $($c0.Utc) UTC: $($c0.Image) $(Limit-Text $c0.CommandLine 160)")
    }
    $report.W3wpChildProcesses    = @($children | Sort-Object Utc | Select-Object -First 25)
    $report.W3wpChildProcessCount = $children.Count
    $report.W3wpCompilerRuns      = $compilerRuns
    $report.ProcessEventSources   = $procSource

    # ------------------------------------------------------------ 7. live state
    $procs    = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $w3wpIds  = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    $badProcs = @($procs | Where-Object {
            ($_.Name -match $rxProcess) -or
            ($_.Name -eq 'svchost.exe' -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '\\(System32|SysWOW64)\\svchost\.exe$') -or
            ($w3wpIds -contains $_.ParentProcessId -and "\$($_.Name)" -match $rxChild)
        } | ForEach-Object { "$($_.Name) pid $($_.ProcessId) $(Limit-Text "$($_.CommandLine)" 200)" })
    if ($badProcs) { $strong.Add("Suspicious running process(es): $(Join-Short $badProcs)") }

    $tempProcs = @($procs | Where-Object { $_.ExecutablePath -like "$env:WINDIR\Temp\*" } |
        ForEach-Object { "$($_.Name) pid $($_.ProcessId) $($_.ExecutablePath)" })
    if ($tempProcs) { $review.Add("Process(es) running from Windows\Temp: $(Join-Short $tempProcs)") }

    $tcp = @(try { Get-NetTCPConnection -ErrorAction Stop } catch { $gaps.Add('Live TCP connections unavailable') })
    $connLine = { "$($_.RemoteAddress):$($_.RemotePort) pid $($_.OwningProcess)" }
    $leads = @($tcp | Where-Object { $ioc.LeadIps -contains $_.RemoteAddress } | ForEach-Object $connLine)
    $conns = @($tcp | Where-Object { $ioc.C2Ips -contains $_.RemoteAddress } | ForEach-Object $connLine)
    $dns   = @(try { Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Entry -match $rxIocDns } | ForEach-Object { $_.Entry } | Sort-Object -Unique } catch { })
    if ($leads) { $review.Add("Talos campaign infrastructure connection(s): $($leads -join '; ')") }
    if ($conns) { $strong.Add("Live connection(s) to published C2 addresses: $($conns -join '; ')") }
    if ($dns)   { $strong.Add("Published C2 name(s) in the DNS cache: $($dns -join '; ')") }
    $report.TalosNetworkLeads   = $leads
    $report.SuspiciousProcesses = @($badProcs) + @($tempProcs)
    $report.C2Connections       = @($conns) + @($dns)

    # ------------------------------------------------------------ 8. Defender, PowerShell log, context
    # Defender quarantined a compiled exploit page on one of our servers a day after the attack, and blocked a stager's
    # schtasks call on another. Either way the artefact is gone from disk, so the detection is the evidence.
    $mp = @(try { Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $sinceUtc.ToLocalTime() } } catch { })
    $firstResource = { $_.Resources | Select-Object -First 1 }
    $mpExploit = @($mp | Where-Object { "$($_.Resources)" -match $rxDefender })
    if ($mpExploit) {
        $strong.Add("$($mpExploit.Count) Microsoft Defender detection(s) on exploit artefacts (the file may be quarantined, so other checks will not see it): $(Join-Short ($mpExploit | ForEach-Object $firstResource))")
    } elseif ($mp) {
        $review.Add("$($mp.Count) Microsoft Defender detection(s) since the start date")
    }
    $report.DefenderDetections = @($mp | Select-Object -First 10 |
        ForEach-Object { "$(Format-Utc $_.InitialDetectionTime) $($_.Resources | Select-Object -First 1)" })

    # PowerShell under an application pool identity (SID S-1-5-82-...). Process auditing was off on most servers we
    # examined; the PowerShell log was what showed the stager on the one that ran it.
    $psApp = @(Get-EventsSince 'Microsoft-Windows-PowerShell/Operational' 4100, 4103, 4104 20000 |
        Where-Object { $_.UserId -and $_.UserId.Value -like 'S-1-5-82-*' } |
        Sort-Object TimeCreated)
    if ($psApp) {
        $review.Add("PowerShell ran as an IIS application pool identity ($($psApp.Count) event(s), first $(Format-Utc $psApp[0].TimeCreated) UTC): expected only if the web application itself hosts PowerShell")
    }
    $report.PowerShellAsAppPool = $psApp.Count

    # Context only: these two do not change the verdict.
    $report.NewServices = @(Get-EventsSince 'System' 7045 15 |
        ForEach-Object { "$(Format-Utc $_.TimeCreated) $($_.Properties[0].Value) -> $(Limit-Text "$($_.Properties[1].Value)" 160)" })
    $report.NewLocalUsers = @(Get-EventsSince 'Security' 4720 15 |
        ForEach-Object { "$(Format-Utc $_.TimeCreated) $($_.Properties[0].Value) created by $($_.Properties[4].Value)" })

    # ------------------------------------------------------------ verdict
    $report.CompromiseVerdict = if ($strong.Count) { 'INDICATORS_FOUND' }
        elseif ($reached.Count -or $ev1309.Count) { 'ATTEMPTS_REACHED_ASPNET' }
        elseif ($scan.High) { 'ATTEMPTS_ONLY' }
        elseif ($review.Count -or -not $classifierOk) { 'REVIEW' }
        else { 'NO_EVIDENCE_FOUND' }
}
$report.StrongIndicators = @($strong)
$report.ReviewItems      = @($review)
$report.CoverageGaps     = @($gaps)

# ================================================================ output
$exit = if ($report.CompromiseVerdict -eq 'INDICATORS_FOUND') { 1 }
    elseif ($patchVerdict -in 'VULNERABLE', 'NO_FIX_LISTED', 'PATCHED_REBOOT_PENDING', 'UNKNOWN') { 2 }
    elseif ($osCveVerdict -in 'VULNERABLE', 'PATCHED_REBOOT_PENDING', 'UNKNOWN') { 2 }
    elseif ($report.CompromiseVerdict -ne 'NO_EVIDENCE_FOUND') { 3 }
    else { 0 }

$os145705 = @($osCves | Where-Object { $_.Cve -eq 'CVE-2026-145705' })[0]
$os105519 = @($osCves | Where-Object { $_.Cve -eq 'CVE-2026-105519' })[0]
$requests = [int]$report.Requests.ExploitRequests
$answered = [int]$report.Requests.Answered200
$pages    = [int]$report.CompiledPayloadCount

# One line for an RMM field or a fleet-wide sort. Printed last, after the readable summary.
$oneLine = "NemesIIS $($report.Host): patch=$patchVerdict osCves=$osCveVerdict cve145705=$($os145705.Status) " +
           "cve105519=$($os105519.Status) compromise=$($report.CompromiseVerdict) exploitRequests=$requests " +
           "http200=$answered compiled=$pages gaps=$($gaps.Count) checked=$($report.TimestampUtc)"

# The .NET line needs a sentence when the verdict alone would mislead: no IIS, but .NET itself is unpatched.
$dllsBehind = @($dlls | Where-Object { $_.Status -eq 'VULNERABLE' })
$dotNetNote = if (-not $w3svc -and $dllsBehind) {
    "IIS is not installed, so the flaw is not reachable here, but $($dllsBehind.Count) System.Web.dll file(s) are below the fixed build"
} elseif (-not $w3svc) { 'IIS is not installed' }
elseif ($patchVerdict -eq 'PATCHED_REBOOT_PENDING') { 'fixed files are on disk but the server has not restarted' }
elseif ($patchVerdict -eq 'NO_FIX_LISTED') { 'no fix is listed for this Windows version' }
elseif ($patchVerdict -eq 'UNKNOWN') { 'the OS build or System.Web.dll could not be read' }
elseif ($patchVerdict -eq 'PATCHED') { "all $($dlls.Count) System.Web.dll file(s) are at or above the fixed build" }
else { "$($dllsBehind.Count) of $($dlls.Count) System.Web.dll file(s) below the fixed build" }

Write-Output "=== NemesIIS check: $($report.Host)   checked $($report.TimestampUtc)"
Write-Output "  $($report.OS) | last boot $boot | restart pending: $reboot"
Write-Output ''
Write-Output "  .NET Framework  CVE-2026-142748 : $patchVerdict - $dotNetNote"
Write-Output "  HTTP.sys        CVE-2026-145705 : $($os145705.Status) - $($os145705.Detail)"
Write-Output "  IIS             CVE-2026-105519 : $($os105519.Status) - $($os105519.Detail)"
Write-Output "  Compromise                      : $($report.CompromiseVerdict) - $requests exploit request(s), $answered answered HTTP 200, $pages compiled page(s), $($gaps.Count) coverage gap(s)"
Write-Output ''
foreach ($d in ($dlls | Where-Object { $_.Status -ne 'PATCHED' })) {
    Write-Output "  [.NET]   $($d.Status) $($d.Version) (fixed in $($d.FixedIn)) $($d.Path)"
}
foreach ($s in $strong) { Write-Output "  [STRONG] $s" }
foreach ($s in $review) { Write-Output "  [REVIEW] $s" }
foreach ($s in $gaps)   { Write-Output "  [GAP]    $s" }

if ($dllsBehind) {
    Write-Output '  ACTION: install the December 2026 .NET Framework security update and restart.'
}
if ($w3svc -and $patchVerdict -eq 'NO_FIX_LISTED') {
    Write-Output '  ACTION: no .NET fix is listed for this Windows version. Take IIS off the internet or retire the server.'
}
if ($osCveVerdict -in 'VULNERABLE', 'PATCHED_REBOOT_PENDING') {
    Write-Output '  ACTION: install the December 2026 Windows update (the 10 December out-of-band cumulative covers both CVE-2026-145705 and CVE-2026-105519) and restart.'
}
if ($report.CompromiseVerdict -eq 'INDICATORS_FOUND') {
    Write-Output '  ACTION: treat as compromised. Do NOT reboot or clean up. Isolate, preserve logs + Temporary ASP.NET Files, then patch and rotate machine keys/secrets.'
}
Write-Output ''
Write-Output "SUMMARY: $oneLine"

$json = [pscustomobject]$report | ConvertTo-Json -Depth 6
Write-Output '--- JSON ---'
Write-Output $json

if ($OutFile) {
    try { [IO.File]::WriteAllText($OutFile, $json) }
    catch { Write-Output "Could not write ${OutFile}: $($_.Exception.Message)" }
}
if (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue) {
    if ($PatchField)      { Ninja-Property-Set $PatchField $patchVerdict }
    if ($CompromiseField) { Ninja-Property-Set $CompromiseField $report.CompromiseVerdict }
    if ($SummaryField)    { Ninja-Property-Set $SummaryField (Limit-Text $oneLine 190) }
}

# Piped into Invoke-Expression there is no script file, and 'exit' would close the caller's window.
if ($PSCommandPath) { exit $exit } else { $global:LASTEXITCODE = $exit }
