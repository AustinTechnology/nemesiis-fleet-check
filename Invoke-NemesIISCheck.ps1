<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748) patch status + compromise triage for one Windows host. Read-only.

.DESCRIPTION
  Built for RMM use (NinjaOne etc): run as SYSTEM, Windows PowerShell 4.0+, no modules, no network access.
  Changes nothing on the host unless -OutFile is given (writes the JSON report there).

  PATCH      every System.Web.dll (Framework folders + GAC) compared with the fixed build for this OS build.
             Fixed-build table and logic from OffSeq nemesiis-check (MIT), commit bffb494.
  COMPROMISE IIS W3C + HTTP.sys HTTPERR logs, Temporary ASP.NET Files compile artefacts, known dropped files,
             new web scripts, w3wp.exe child processes (Security 4688 / Sysmon 1), live processes and
             connections to published C2 addresses. Indicators: Huntress, Field Effect, Searchlight Cyber
             (as published to 10 Dec 2026) plus indicators from Austin Technology incident response.

  PatchVerdict       PATCHED | PATCHED_REBOOT_PENDING | VULNERABLE | NO_FIX_LISTED | UNKNOWN | NOT_APPLICABLE_NO_IIS
  CompromiseVerdict  INDICATORS_FOUND | ATTEMPTS_REACHED_ASPNET | ATTEMPTS_ONLY | REVIEW | NO_EVIDENCE_FOUND

  Exit code  0 patched and nothing found (or no IIS)
             1 INDICATORS_FOUND  -> do not reboot, isolate, preserve evidence
             2 not patched (VULNERABLE / NO_FIX_LISTED / PATCHED_REBOOT_PENDING / UNKNOWN)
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
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-Since', $Since.ToString('s'), '-MaxLogMinutes', $MaxLogMinutes)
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

# ---------------------------------------------------------------- functions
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

$rxOpt  = [Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
# Logs are read byte-for-byte (Latin-1) so both UTF-8 and ANSI logs can be judged; see Get-RequestSeverity.
$latin1  = [Text.Encoding]::GetEncoding(28591)
# Cheap first pass over every log line. Real IIS logs often show U+2028 as '?' and typographic quotes as '"',
# so the VB keywords and the WinSxS carrier path matter more than the Unicode characters.
$rxPre   = New-Object regex ('winsxs|nemesiis|shared.{1,9}sub|#.{0,3}if.{1,3}\w+=|%e2%80%(a8|a9|9c|9d)|%ef%bc%82|%(93|94|85|c2%85)|%u(2028|2029|201c|201d|ff02|0022|0085)|\u00e2\u0080|\u00ef\u00bc|\u00c3\u00a2|[\u0085\u0093\u0094\u2028\u2029\u201c\u201d\uff02]|[/\\]\.{3,}[/\\]|%2e%2e%2e|%25(e2|u2|2e|22|9|ef)|(%22|")[\s+%20]*,[\s+%20]*\d', $rxOpt)
$rxPct   = New-Object regex ('%([0-9a-f]{2})', $rxOpt)
$rxPctU  = New-Object regex ('%u([0-9a-f]{4})', $rxOpt)
$rxSep   = New-Object regex ('[\u2028\u2029\u0085]|\u00e2\u20ac[\u00a8\u00a9]|\u00c2\u2026', $rxOpt)
$rxQuote = New-Object regex ('[\u201c\u201d\uff02\u0093\u0094]|\u00e2\u20ac[\u0153\u009d]', $rxOpt)
$rxVbNew = New-Object regex ('shared\s+sub\s+new', $rxOpt)
$rxVbDir = New-Object regex ('#\s*(if\s+\w+\s*=|const\s+\w+\s*=|end\s*if|end\s+externalsource|externalsource)', $rxOpt)
$rxDots  = New-Object regex ('[/\\]\.{3,}\s*[/\\]', $rxOpt)
$rxMark  = New-Object regex ('nemesiis-(rce|cmd)|__nemesiis|x-nemesiis|"nemesiis-r"', $rxOpt)
# Microsoft's Azure WAF rule in one line: quote , digits ) line-break  -- the #ExternalSource breakout itself.
$rxBreak = New-Object regex ('(?:["\u201c\u201d\uff02\u0093\u0094]|\u00e2\u20ac[\u0153\u009d])\s*[,\uff0c]\s*[\d\uff10-\uff19]+[a-z%&]{0,2}\s*[)\uff09]\s*(?:[\x00\r\n\u0085\u2028\u2029]|\u00c2\u2026|\u00e2\u20ac[\u00a8\u00a9])', $rxOpt)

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
                if ($hits.Count -lt 5000) {
                    $hits.Add([pscustomobject]@{
                        Utc = "$($rec['date']) $($rec['time'])"; ClientIp = $rec['c-ip']; Method = $rec['cs-method']
                        Status = $rec['sc-status']; SubStatus = $rec['sc-substatus']; TimeTakenMs = $rec['time-taken']
                        Source = if ($isErr) { 'HTTPERR' } else { 'W3C' }; File = $f.Name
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

# ---------------------------------------------------------------- host + patch status
$nt     = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
$build  = [int]$nt.CurrentBuildNumber
$osCim  = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$w3svc  = Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W3SVC'
$svc    = Get-Service W3SVC -ErrorAction SilentlyContinue
$comp   = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
$aspnet = @('ASPNET45', 'ASPNET', 'NetFxExtensibility45', 'NetFxExtensibility' | Where-Object { $comp.$_ -eq 1 })
$admin  = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { $gaps.Add('Not elevated: registry, Security log and Temp folders may be unreadable') }

$dlls = @(foreach ($f in Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\System.Web.dll",
        "$env:WINDIR\Microsoft.NET\assembly\GAC_*\System.Web\*\System.Web.dll",
        "$env:WINDIR\assembly\GAC_*\System.Web\*\System.Web.dll" -ErrorAction SilentlyContinue) {
    $vi  = $f.VersionInfo
    $v   = [version]"$($vi.FileMajorPart).$($vi.FileMinorPart).$($vi.FileBuildPart).$($vi.FilePrivatePart)"
    $min = Get-FixedBuild $v $build
    [pscustomobject]@{ Path = $f.FullName; Version = "$v"; FixedIn = $min
        Status = if (-not $min) { 'NO_FIX_LISTED' } elseif ($v -ge [version]$min) { 'PATCHED' } else { 'VULNERABLE' } }
})
$reboot = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
          (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$boot   = if ($osCim) { $osCim.LastBootUpTime.ToUniversalTime().ToString('s') + 'Z' } else { $null }

$patchVerdict = if (-not $w3svc) { 'NOT_APPLICABLE_NO_IIS' }
    elseif (-not $build -or -not $dlls) { 'UNKNOWN' }
    elseif ($dlls.Status -contains 'VULNERABLE') { 'VULNERABLE' }
    elseif ($dlls.Status -contains 'NO_FIX_LISTED') { 'NO_FIX_LISTED' }
    elseif ($reboot) { 'PATCHED_REBOOT_PENDING' }
    else { 'PATCHED' }

$report = [ordered]@{
    Host = $env:COMPUTERNAME
    TimestampUtc = (Get-Date).ToUniversalTime().ToString('s') + 'Z'
    OS = "$(if ($osCim) { $osCim.Caption } else { $nt.ProductName }) build $build.$($nt.UBR)"
    LastBootUtc = $boot
    SinceUtc = $sinceUtc.ToString('s') + 'Z'
    PatchVerdict = $patchVerdict
    CompromiseVerdict = $null
    W3SVC = if (-not $w3svc) { $null } elseif ($svc) { "$($svc.Status)" } else { 'UNREADABLE' }
    AspNetComponents = $aspnet -join ','
    RebootPending = $reboot
    SystemWeb = $dlls
}

if ($w3svc) {
    # ------------------------------------------------------------ IIS config: log folders and web roots
    $logDirs = @("$env:SystemDrive\inetpub\logs\LogFiles"); $roots = @("$env:SystemDrive\inetpub\wwwroot"); $aspnetPipeline = $null
    try {
        $ah = [xml](Get-Content -LiteralPath "$env:WINDIR\System32\inetsrv\config\applicationHost.config" -Raw -ErrorAction Stop)
        foreach ($n in $ah.SelectNodes('//logFile[@directory] | //centralW3CLogFile[@directory]')) { $logDirs += Expand-ConfigPath $n.GetAttribute('directory') }
        foreach ($n in $ah.SelectNodes('//sites/site/application/virtualDirectory[@physicalPath]')) { $roots += Expand-ConfigPath $n.GetAttribute('physicalPath') }
        # Classic ASP.NET is in the IIS pipeline only via the ManagedEngine global module (integrated mode) or an
        # aspnet_isapi.dll handler (classic mode). Without either, an exploit request cannot reach the compiler.
        $aspnetPipeline = [bool]($ah.SelectNodes('//globalModules/add[starts-with(@name,"ManagedEngine")]').Count -or
            ($ah.SelectNodes('//handlers/add[@scriptProcessor]') | Where-Object { $_.GetAttribute('scriptProcessor') -match 'aspnet_isapi\.dll' }))
    } catch { $gaps.Add("applicationHost.config unreadable ($($_.Exception.Message)): only default log and web-root paths checked") }
    $errDir = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue).ErrorLoggingDir
    $errDir = if ($errDir) { Join-Path (Expand-ConfigPath $errDir) 'HTTPERR' } else { "$env:WINDIR\System32\LogFiles\HTTPERR" }
    # Local paths only: never authenticate to a share named in IIS config.
    $logDirs = @($logDirs | Where-Object { $_ -and $_ -notlike '\\*' } | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $roots   = @($roots | Where-Object { $_ -and $_ -notlike '\\*' } | Sort-Object -Unique | Where-Object { Test-Path -LiteralPath $_ })
    $roots   = @(foreach ($r in $roots) { if (-not ($roots | Where-Object { $_ -ne $r -and $r.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) })) { $r } })

    # ------------------------------------------------------------ 1. request logs
    $w3cFiles = @(if ($logDirs) { Get-ChildItem -LiteralPath $logDirs -Recurse -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc } })
    $errFiles = @(if (Test-Path -LiteralPath $errDir) { Get-ChildItem -LiteralPath $errDir -File -Filter *.log -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc } })
    if (-not $w3cFiles) { $gaps.Add('No IIS W3C logs since the start date (logging not installed, disabled, or stored elsewhere): request history is blind') }
    if (-not $errFiles) { $gaps.Add("No HTTPERR logs since the start date in $errDir") }
    $scan = Search-ExploitLog @(@($errFiles) + @($w3cFiles) | Sort-Object LastWriteTimeUtc -Descending) $MaxLogMinutes
    if ($scan.FilesSkipped) { $gaps.Add("Log scan hit the $MaxLogMinutes minute budget: $($scan.FilesSkipped) older log file(s) not read (rerun with a larger -MaxLogMinutes)") }
    if ($scan.FilesUnreadable) { $gaps.Add("$($scan.FilesUnreadable) log file(s) could not be read") }
    $hits = @($scan.Hits)
    # Requests rejected with 400/404 did not compile. 200 = the injected page ran; 500 = it may have reached the compiler.
    # Not a compiler 500: 500.19 (IIS config could not be loaded, before any handler runs), or any 500 when classic
    # ASP.NET is not in the IIS pipeline at all (for example a PHP-only site).
    $ran      = @($hits | Where-Object { $_.Source -eq 'W3C' -and $_.Status -eq '200' })
    $err500   = @($hits | Where-Object { $_.Source -eq 'W3C' -and $_.Status -eq '500' })
    $reached  = @($err500 | Where-Object { $_.SubStatus -ne '19' -and $aspnetPipeline -ne $false })
    $preHandler = $err500.Count - $reached.Count
    if ($aspnetPipeline -eq $false) { $report.AspNetInPipeline = $false } elseif ($aspnetPipeline) { $report.AspNetInPipeline = $true } else { $report.AspNetInPipeline = 'UNKNOWN' }
    if ($ran) { $strong.Add("$($ran.Count) exploit request(s) answered HTTP 200, first $($ran[0].Utc) UTC from $($ran[0].ClientIp)") }
    $ordered = @($hits | Sort-Object Utc)
    $report.Requests = [ordered]@{
        LogFolders = @($logDirs) + $errDir
        FilesScanned = $scan.FilesScanned; LinesScanned = $scan.Lines
        ExploitRequests = $scan.High; WeakSignals = $scan.Low
        Answered200 = $ran.Count; Answered500 = $reached.Count; Answered500BeforeAspNet = $preHandler
        FirstUtc = if ($ordered) { $ordered[0].Utc } else { $null }
        LastUtc = if ($ordered) { $ordered[-1].Utc } else { $null }
        ByStatus = @($hits | Group-Object Source, Status | Sort-Object Count -Descending | ForEach-Object { "$($_.Name)=$($_.Count)" })
        SourceIPs = @($hits | Group-Object ClientIp | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Name)=$($_.Count)" })
        Samples = @(@($ran | Select-Object -First 5) + @($reached | Select-Object -First 3) + @($ordered | Select-Object -First 2) | Select-Object -First 8)
    }

    # ------------------------------------------------------------ 2. compile artefacts
    # Each compiled page leaves <page>.<hash>.compiled whose virtualPath holds the request path, payload included.
    $tempDirs = @(Get-ChildItem "$env:WINDIR\Microsoft.NET\Framework*\v*\Temporary ASP.NET Files" -Directory -ErrorAction SilentlyContinue)
    $rxPayload = New-Object regex ('winsxs|aspnet_webadmin|shared\s+sub\s+new|nemesiis|\u2028|&#x2028;', $rxOpt)
    $compiled = @(foreach ($t in $tempDirs) {
        Get-ChildItem -LiteralPath $t.FullName -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.compiled', '.vb' -and $_.LastWriteTimeUtc -ge $sinceUtc } | ForEach-Object {
            $text = try { [IO.File]::ReadAllText($_.FullName) } catch { '' }
            if ($rxPayload.IsMatch($text)) {
                $vp = [regex]::Match($text, 'virtualPath="([^>]{0,600})').Groups[1].Value
                [pscustomobject]@{ WrittenUtc = $_.LastWriteTimeUtc.ToString('s'); File = $_.FullName; Payload = Limit-Text $vp 600
                    MachineKeyTheft = [bool]($text -match 'MachineKey|autogenKeys|ValidationKey|DecryptionKey') }
            }
        }
    })
    if ($compiled) { $strong.Add("$($compiled.Count) injected page(s) compiled by ASP.NET, first $(($compiled | Sort-Object WrittenUtc)[0].WrittenUtc) UTC") }
    if ($compiled | Where-Object { $_.MachineKeyTheft }) { $strong.Add('A compiled payload reads the ASP.NET machineKey: rotate machine keys after patching (ViewState forgery survives the patch)') }
    $report.CompiledPayloads = @($compiled | Sort-Object WrittenUtc | Select-Object -First 20)
    $report.CompiledPayloadCount = $compiled.Count

    # ------------------------------------------------------------ 3. dropped files
    $tempPaths = "$env:WINDIR\Temp", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp"
    $rxDropStrong = '^(o_\w{6}\.txt|nmx_.*\.txt|gp\.exe|svchost\.exe|nm-helper\.exe|nw\.exe|iis2\.exe|finalnimagent\.exe|winsvc\.exe|v8agent\.exe|avkiller.*|zz_probe\.txt|xmrig.*|GodPotato.*)$'
    $rxDropReview = '^(KB\d+\.tmp|o|e|install\.ps1)$'
    $tempPaths = @($tempPaths | Where-Object { Test-Path -LiteralPath $_ })
    $tempFiles = @(if ($tempPaths) { Get-ChildItem -LiteralPath $tempPaths -File -Force -ErrorAction SilentlyContinue } ) | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc -or $_.CreationTimeUtc -ge $sinceUtc }
    $tempFiles = @($tempFiles)
    $drops = @($tempFiles | Where-Object { $_.Name -match $rxDropStrong } | ForEach-Object { "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName) ($($_.Length) bytes)" })
    $dropsReview = @($tempFiles | Where-Object { $_.Name -match $rxDropReview } | ForEach-Object { "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName) ($($_.Length) bytes)" })
    if ($drops) { $strong.Add("$($drops.Count) known attacker file name(s) in Temp: $(Limit-Text ($drops -join '; ') 300)") }
    if ($dropsReview) { $review.Add("$($dropsReview.Count) possible command-output file(s) in Temp: $(Limit-Text ($dropsReview -join '; ') 300)") }
    $report.DroppedFiles = @($drops) + @($dropsReview)
    $report.OtherNewTempExecutables = @($tempFiles | Where-Object { $_.Extension -match '^\.(exe|dll|ps1|bat|cmd|vbs|js|hta)$' -and $_.Name -notmatch $rxDropStrong } | Select-Object -First 15 | ForEach-Object { "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName)" })

    # ------------------------------------------------------------ 4. web roots
    $webNew = @(); $probe = @(); $cfgChanged = @()
    foreach ($r in $roots) {
        Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTimeUtc -ge $sinceUtc -or $_.CreationTimeUtc -ge $sinceUtc } | ForEach-Object {
            if ($_.Name -eq 'zz_probe.txt') { $probe += $_.FullName }
            elseif ($_.Extension -match '^\.(aspx|ashx|asmx|asp|cshtml|vbhtml|svc|soap|ascx|master)$') { $webNew += "$($_.LastWriteTimeUtc.ToString('s')) created $($_.CreationTimeUtc.ToString('s')) $($_.FullName)" }
            elseif ($_.Name -eq 'web.config') { $cfgChanged += "$($_.LastWriteTimeUtc.ToString('s')) $($_.FullName)" }
        }
    }
    if ($probe) { $strong.Add("zz_probe.txt (attacker write test) in web root: $($probe[0])") }
    if ($webNew) { $review.Add("$($webNew.Count) web script(s) created or changed since the start date (web shell check)") }
    if ($cfgChanged) { $review.Add("$($cfgChanged.Count) web.config file(s) changed since the start date") }
    $report.WebRoots = $roots
    $report.NewWebScripts = @($webNew | Select-Object -First 25)
    $report.ChangedWebConfigs = @($cfgChanged | Select-Object -First 10)

    # ------------------------------------------------------------ 5. w3wp.exe child processes (4688 / Sysmon 1)
    $rxChild = '\\(cmd|powershell|pwsh|whoami|hostname|ipconfig|tasklist|netstat|net1?|systeminfo|nltest|certutil|curl|bitsadmin|findstr|reg|rundll32|regsvr32|mshta|cscript|wscript|route|quser|query|wmic|schtasks|sc|arp|nslookup|ping)\.exe$'
    $ts = $sinceUtc.ToString('yyyy-MM-ddTHH:mm:ss.000Z')
    $children = New-Object System.Collections.Generic.List[object]; $compilerRuns = 0; $procSource = @()
    foreach ($q in @(
            @{ Log = 'Security'; Id = 4688; Parent = 'ParentProcessName'; Image = 'NewProcessName' },
            @{ Log = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; Parent = 'ParentImage'; Image = 'Image' })) {
        $any = Get-WinEvent -LogName $q.Log -FilterXPath "*[System[(EventID=$($q.Id)) and TimeCreated[@SystemTime>='$ts']]]" -MaxEvents 1 -ErrorAction SilentlyContinue
        if (-not $any) { continue }
        $procSource += $q.Log
        # Event XPath has no contains() and compares case-sensitively, and the logged w3wp.exe path varies in case
        # (c:\windows\system32\... is common), so ask for each spelling, a few per query to stay under the filter limit.
        $paths = @(foreach ($drv in $env:SystemDrive.ToUpper(), $env:SystemDrive.ToLower()) { foreach ($win in 'Windows', 'WINDOWS', 'windows') {
                    foreach ($sys in 'System32', 'system32', 'SysWOW64', 'syswow64', 'SysWow64') { "$drv\$win\$sys\inetsrv\w3wp.exe" } } })
        for ($i = 0; $i -lt $paths.Count; $i += 6) {
            $or = ($paths[$i..([Math]::Min($i + 5, $paths.Count - 1))] | ForEach-Object { "Data[@Name='$($q.Parent)']='$_'" }) -join ' or '
            $xp = "*[System[(EventID=$($q.Id)) and TimeCreated[@SystemTime>='$ts']]] and *[EventData[$or]]"
            foreach ($e in @(Get-WinEvent -LogName $q.Log -FilterXPath $xp -ErrorAction SilentlyContinue)) {
                $d = @{}; foreach ($n in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                $img = "$($d[$q.Image])"
                if ($img -match '\\(vbc|csc)\.exe$') { $compilerRuns++ }
                elseif ($img -match $rxChild) { $children.Add([pscustomobject]@{ Utc = $e.TimeCreated.ToUniversalTime().ToString('s'); Image = $img; CommandLine = Limit-Text "$($d['CommandLine'])" 400; User = "$($d['SubjectUserName'])$($d['User'])" }) }
            }
        }
    }
    if (-not $procSource) { $gaps.Add('No process-creation events (Security 4688 / Sysmon 1) since the start date: w3wp.exe child processes cannot be checked') }
    elseif ($procSource.Count -eq 1 -and $procSource[0] -eq 'Security' -and $build -lt 14393) { $gaps.Add('Security 4688 on this OS has no parent process name: w3wp.exe child processes cannot be checked from it') }
    if ($children.Count) { $c0 = @($children | Sort-Object Utc)[0]; $strong.Add("$($children.Count) shell/recon process(es) started by w3wp.exe, first $($c0.Utc) UTC: $($c0.Image) $(Limit-Text $c0.CommandLine 160)") }
    $report.W3wpChildProcesses = @($children | Sort-Object Utc | Select-Object -First 25)
    $report.W3wpChildProcessCount = $children.Count
    $report.W3wpCompilerRuns = $compilerRuns
    $report.ProcessEventSources = $procSource

    # ------------------------------------------------------------ 6. live state
    $iocIps = '149.104.111.71', '132.243.175.158', '129.226.91.205', '38.102.85.181', '45.39.198.18', '179.43.175.22'
    $rxIocDns = '888317\.xyz|kaquanhao\.oss-cn-hongkong\.aliyuncs\.com|45-39-198-18\.sslip\.io|179\.43\.175\.22\.nip\.io|moneroocean'
    $procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $w3wpIds = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
    $badProcs = @($procs | Where-Object {
            ($_.Name -match '^(gp|nm-helper|nw|iis2|finalnimagent|winsvc|v8agent|xmrig.*)\.exe$') -or
            ($_.Name -eq 'svchost.exe' -and $_.ExecutablePath -and $_.ExecutablePath -notmatch '\\(System32|SysWOW64)\\svchost\.exe$') -or
            ($w3wpIds -contains $_.ParentProcessId -and "\$($_.Name)" -match $rxChild)
        } | ForEach-Object { "$($_.Name) pid $($_.ProcessId) $(Limit-Text "$($_.CommandLine)" 200)" })
    if ($badProcs) { $strong.Add("Suspicious running process(es): $(Limit-Text ($badProcs -join '; ') 300)") }
    $tempProcs = @($procs | Where-Object { $_.ExecutablePath -like "$env:WINDIR\Temp\*" } | ForEach-Object { "$($_.Name) pid $($_.ProcessId) $($_.ExecutablePath)" })
    if ($tempProcs) { $review.Add("Process(es) running from Windows\Temp: $(Limit-Text ($tempProcs -join '; ') 300)") }
    $conns = @(try { Get-NetTCPConnection -ErrorAction Stop | Where-Object { $iocIps -contains $_.RemoteAddress } | ForEach-Object { "$($_.RemoteAddress):$($_.RemotePort) pid $($_.OwningProcess)" } } catch { })
    $dns   = @(try { Get-DnsClientCache -ErrorAction Stop | Where-Object { $_.Entry -match $rxIocDns } | ForEach-Object { $_.Entry } | Sort-Object -Unique } catch { })
    if ($conns) { $strong.Add("Live connection(s) to published C2 addresses: $($conns -join '; ')") }
    if ($dns) { $strong.Add("Published C2 name(s) in the DNS cache: $($dns -join '; ')") }
    $report.SuspiciousProcesses = @($badProcs) + @($tempProcs)
    $report.C2Connections = @($conns) + @($dns)

    # ------------------------------------------------------------ 7. context only (does not change the verdict)
    $report.DefenderDetections = @(try { Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $sinceUtc.ToLocalTime() } | Select-Object -First 10 | ForEach-Object { "$($_.InitialDetectionTime.ToUniversalTime().ToString('s')) $(($_.Resources | Select-Object -First 1))" } } catch { })
    if ($report.DefenderDetections) { $review.Add("$($report.DefenderDetections.Count) Microsoft Defender detection(s) since the start date") }
    $report.NewServices = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 7045; StartTime = $sinceUtc.ToLocalTime() } -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { "$($_.TimeCreated.ToUniversalTime().ToString('s')) $($_.Properties[0].Value) -> $(Limit-Text "$($_.Properties[1].Value)" 160)" })
    $report.NewLocalUsers = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $sinceUtc.ToLocalTime() } -ErrorAction SilentlyContinue | Select-Object -First 15 | ForEach-Object { "$($_.TimeCreated.ToUniversalTime().ToString('s')) $($_.Properties[0].Value) created by $($_.Properties[4].Value)" })

    $report.CompromiseVerdict = if ($strong.Count) { 'INDICATORS_FOUND' }
        elseif ($reached.Count) { 'ATTEMPTS_REACHED_ASPNET' }
        elseif ($scan.High) { 'ATTEMPTS_ONLY' }
        elseif ($review.Count) { 'REVIEW' }
        else { 'NO_EVIDENCE_FOUND' }
} else {
    $report.CompromiseVerdict = 'NO_EVIDENCE_FOUND'
}
$report.StrongIndicators = @($strong)
$report.ReviewItems = @($review)
$report.CoverageGaps = @($gaps)

# ---------------------------------------------------------------- output
$exit = if ($report.CompromiseVerdict -eq 'INDICATORS_FOUND') { 1 }
    elseif ($patchVerdict -in 'VULNERABLE', 'NO_FIX_LISTED', 'PATCHED_REBOOT_PENDING', 'UNKNOWN') { 2 }
    elseif ($report.CompromiseVerdict -ne 'NO_EVIDENCE_FOUND') { 3 }
    else { 0 }
$oneLine = "NemesIIS $($report.Host): patch=$patchVerdict compromise=$($report.CompromiseVerdict) exploitRequests=$([int]$report.Requests.ExploitRequests) http200=$([int]$report.Requests.Answered200) compiled=$([int]$report.CompiledPayloadCount) gaps=$($gaps.Count) checked=$($report.TimestampUtc)"

Write-Output "=== $oneLine"
Write-Output "OS: $($report.OS) | last boot $boot | reboot pending: $reboot | ASP.NET components: $($report.AspNetComponents)"
foreach ($d in ($dlls | Where-Object { $_.Status -ne 'PATCHED' })) { Write-Output "  [$($d.Status)] $($d.Version) (fixed in $($d.FixedIn)) $($d.Path)" }
foreach ($s in $strong) { Write-Output "  [STRONG] $s" }
foreach ($s in $review) { Write-Output "  [REVIEW] $s" }
foreach ($s in $gaps)   { Write-Output "  [GAP]    $s" }
if ($report.CompromiseVerdict -eq 'INDICATORS_FOUND') {
    Write-Output '  ACTION: treat as compromised. Do NOT reboot or clean up. Isolate, preserve logs + Temporary ASP.NET Files, then patch and rotate machine keys/secrets.'
}
$json = [pscustomobject]$report | ConvertTo-Json -Depth 6
Write-Output '--- JSON ---'
Write-Output $json

if ($OutFile) { try { [IO.File]::WriteAllText($OutFile, $json) } catch { Write-Output "Could not write ${OutFile}: $($_.Exception.Message)" } }
if (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue) {
    if ($PatchField)      { Ninja-Property-Set $PatchField $patchVerdict }
    if ($CompromiseField) { Ninja-Property-Set $CompromiseField $report.CompromiseVerdict }
    if ($SummaryField)    { Ninja-Property-Set $SummaryField (Limit-Text $oneLine 190) }
}
exit $exit
