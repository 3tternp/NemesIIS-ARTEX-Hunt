<#
.SYNOPSIS
    Read-only hunt for ARTEX agentic-AI post-exploitation activity on IIS / ASP.NET servers hit by
    NemesIIS (CVE-2026-142748), plus a short patch and secrets-at-risk check.

.DESCRIPTION
    Companion to the Vairav Security Advisory VTS-SA-2026-1213-NEMESIISARTEX. It complements
    NemesIIS-Check.ps1 / NemesIIS-LogHunt.ps1 (VTS-SA-2026-1210-NEMESIIS): those tools look for the
    exploit itself; this one looks for what ARTEX agents do after it.

    Host mode (Windows, run elevated):
      1. Patch state: .NET Framework fix for CVE-2026-142748 (System.Web.dll), the 10 Dec 2026
         out-of-band IIS update for CVE-2026-105519 (OS build), pending restart, and whether the
         server was still unpatched after mass exploitation began (9 Dec 2026), which means its
         machine keys and secrets must be treated as stolen.
      2. ARTEX activity in process-creation history (Sysmon 1, Security 4688, PowerShell 4104):
         "artex-NNNN" echo markers and ARTEX status labels, machineKey and auto-generated key
         hunting, Azure Arc identity endpoint probes, HashiCorp Vault / token / connection-string
         searches, domain share access (IPC$, NETLOGON, SYSVOL), potato privilege tools, Redis
         probes, web-shell writes, webhook relays, secret-file sweeps, machine-pace command bursts
         from w3wp.exe, and the w3wp -> vbc.exe -> cmd chain.
      3. Files and live state: sh.aspx and other web shells (including Office Web Apps roots),
         numbered short-lived shells, srv.exe / potato binaries, the eSentire "ARTEX panel" kit,
         w3wp.exe child processes, connections to published ARTEX infrastructure, Defender
         detections (Behavior:Win64/ArtexAI, IISNemes), and an ARTEX console installed on the host.
      4. Secrets at risk: per IIS application, explicit machineKey, connection strings, secret-like
         appSettings and Vault references, listed by NAME only so they can be rotated.

    Log mode (any OS, PowerShell 7 or 5.1): -LogPath scans IIS W3C and NGINX/Apache access logs for
    ARTEX user agents (artex-enrich/*, norma/*), published ARTEX infrastructure, web-shell requests and
    machine-speed scanning bursts.

    Offline mode (any OS): -ProcessEventsCsv analyses process events exported from an EDR or SIEM
    (columns TimeCreated, ParentImage, Image, CommandLine; optional Computer, User).

    The script never changes the system, never sends network traffic, never prints secret values.

.PARAMETER Since
    Start of the hunt window. Default 2026-12-09 (start of NemesIIS mass exploitation).
.PARAMETER LogPath
    Folder or file(s) with web server logs (.log, .txt, .gz). On Windows the IIS log folders are
    added automatically unless -NoIisLogs.
.PARAMETER ProcessEventsCsv
    CSV of process events to analyse instead of (or as well as) the local event logs.
.PARAMETER SkipHost
    Skip host checks (patch, files, events, live state). Implied on non-Windows systems.
.PARAMETER Json
    Write the result as JSON to stdout.
.PARAMETER OutDir
    Also save JSON + CSV of findings to this folder.

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\ARTEX-Hunt.ps1
.EXAMPLE
    pwsh ./ARTEX-Hunt.ps1 -LogPath ./iis-logs -ProcessEventsCsv ./edr-export.csv -Json

.NOTES
    Exit codes: 0 no ARTEX evidence and patched | 1 vulnerable or restart pending, no evidence |
    2 suspicious (medium findings) | 3 ARTEX or compromise evidence (high/critical findings) |
    4 undetermined (error, not elevated, nothing to analyse).
    Vairav Cyber Threat Intelligence Team. MIT licence. Tested offline on Linux PowerShell 7 only.
#>
[CmdletBinding()]
param(
    [datetime]$Since = '2026-12-09',
    [string[]]$LogPath,
    [string]$ProcessEventsCsv,
    [switch]$SkipHost,
    [switch]$NoIisLogs,
    [switch]$Json,
    [string]$OutDir,
    [int]$MaxFiles = 30000,
    [int]$MaxLogLines = 5000000
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Continue'
$script:ToolVersion = '1.0.0'
$script:AdvisoryId = 'VTS-SA-2026-1213-NEMESIISARTEX'
$script:Findings = New-Object System.Collections.Generic.List[object]
$script:Notes = New-Object System.Collections.Generic.List[string]
$script:Secrets = New-Object System.Collections.Generic.List[object]

# --------------------------------------------------------------------------------------------
# Reference data. Sources (see README "Sources"):
#   MS-1211  Microsoft Threat Intelligence, 11 Dec 2026, ASP.NET / IIS exploitation guidance
#   MS-1125  Microsoft Threat Intelligence, 25 Nov 2026, "What defenders need to know: ARTEX"
#   ESN      eSentire, Dec 2026, "IIS it over yet?" (ARTEX panel kit)
#   BD       Bitdefender, Dec 2026, "NemesIIS: AI agents join edge exploitation playbook"
#   SRC      ARTEX source code (Autumn-27/ARTEX v0.3.15 backup; BaaRai/Norma fork) read by Vairav
#   RL       ReversingLabs, ARTEX detection strategies
#   ARC      Microsoft Learn, Azure Arc-enabled servers managed identity
# --------------------------------------------------------------------------------------------
$script:MassExploitStart = [datetime]'2026-12-09T07:33:00Z'   # BD: first exploit requests, 07:33 UTC 9 Dec

# .NET Framework fix for CVE-2026-142748 (System.Web.dll ProductVersion; same table as NemesIIS-Check.ps1)
$script:FixedV4 = @{
    '4.8.1' = [version]'4.8.9366.0'
    '4.8'   = [version]'4.8.4813.0'
    '4.7'   = [version]'4.7.4152.0'
}

# 10 Dec 2026 out-of-band IIS update for CVE-2026-105519 (same table as the IIS-CVE-2026-105519 checker)
$script:OobFixes = @(
    @{ Build = 14393; Server = $null;  Kb = 'KB5143581'; Fixed = 9784;  Hotpatch = $null;       HotFixed = 0 },
    @{ Build = 17763; Server = $null;  Kb = 'KB5143582'; Fixed = 9625;  Hotpatch = $null;       HotFixed = 0 },
    @{ Build = 19044; Server = $null;  Kb = 'KB5143583'; Fixed = 7943;  Hotpatch = $null;       HotFixed = 0 },
    @{ Build = 19045; Server = $null;  Kb = 'KB5143583'; Fixed = 7943;  Hotpatch = $null;       HotFixed = 0 },
    @{ Build = 20348; Server = $null;  Kb = 'KB5143584'; Fixed = 6019;  Hotpatch = $null;       HotFixed = 0 },
    @{ Build = 26100; Server = $true;  Kb = 'KB5143580'; Fixed = 34034; Hotpatch = 'KB5143588'; HotFixed = 33922; PrevRegular = 34029 },
    @{ Build = 26100; Server = $false; Kb = 'KB5143579'; Fixed = 10251; Hotpatch = 'KB5143587'; HotFixed = 10187; PrevRegular = 10248 },
    @{ Build = 26200; Server = $null;  Kb = 'KB5143579'; Fixed = 10251; Hotpatch = 'KB5143587'; HotFixed = 10187; PrevRegular = 10248 },
    @{ Build = 26300; Server = $null;  Kb = 'KB5143579'; Fixed = 10251; Hotpatch = 'KB5143587'; HotFixed = 10187; PrevRegular = 10248 },
    @{ Build = 28000; Server = $null;  Kb = 'KB5143578'; Fixed = 3782;  Hotpatch = $null;       HotFixed = 0 }
)

# Command-line rules. Each rule: id, regex, severity, title, source. Matching is case-insensitive.
$script:CommandRules = @(
    @{ id = 'ARTEX-MARKER';   sev = 'High';   src = 'MS-1211'; title = 'ARTEX "artex-NNNN" echo marker';
       re = '\bartex-\d{3,}\b' },
    @{ id = 'ARTEX-STATUS';   sev = 'High';   src = 'ESN, BD'; title = 'ARTEX status label in command or script';
       re = '\bARTEX-(P\d+|FLEET|AVK|[A-Z]{2,8}\d*)[-_:]' },
    @{ id = 'ARTEX-NAME';     sev = 'Medium'; src = 'MS-1211'; title = 'Command line names ARTEX';
       re = '\bartex\b' },
    @{ id = 'MACHINEKEY-HUNT'; sev = 'High';  src = 'MS-1211, Sophos'; title = 'Search for ASP.NET machineKey in configuration';
       re = '(findstr|select-string|\bsls\b|\bgrep\b|\brg\b|\btype\b|get-content|\bgc\b|\bcat\b|getelementsbytagname|selectnodes|xpath).{0,200}machine\s*key|machinekey.{0,200}(v[24]\.0\.\d+\\config|\\web\.config|\\machine\.config)' },
    @{ id = 'AUTOGENKEY';     sev = 'High';   src = 'Sophos'; title = 'Query of ASP.NET auto-generated machine keys in the registry';
       re = 'AutoGenKey(V4|CreationTime|Format)?\b|Software\\Microsoft\\ASP\.NET\\[0-9.]+\\AutoGen' },
    @{ id = 'ARC-IMDS';       sev = 'High';   src = 'MS-1211, ARC'; title = 'Probe of the Azure Arc managed identity endpoint';
       re = '(localhost|127\.0\.0\.1):40342|\bIDENTITY_ENDPOINT\b|\bIMDS_ENDPOINT\b|/metadata/identity/oauth2/token|AzureConnectedMachineAgent\\Tokens' },
    @{ id = 'CLOUD-IMDS';     sev = 'Medium'; src = 'MS-1125'; title = 'Probe of the cloud instance metadata service';
       re = '169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200' },
    @{ id = 'VAULT-HUNT';     sev = 'Medium'; src = 'MS-1211'; title = 'Search for HashiCorp Vault references or tokens';
       re = '\bVAULT_(TOKEN|ADDR|ROLE_ID|SECRET_ID)\b|\.vault-token|\bhv[sbr]\.[A-Za-z0-9_-]{8,}|\bvault\s+(token|kv|read|login|write)\b|hashicorp' },
    @{ id = 'SECRET-SEARCH';  sev = 'Medium'; src = 'MS-1211, Huntress'; title = 'Search for connection strings, keys or passwords in files';
       re = '(findstr|select-string|\bsls\b|\bgrep\b|\brg\b).{0,200}(connectionstring|password|pwd=|AWS_ACCESS_KEY_ID|AWS_SECRET|DATABASE_URL|client_secret|api[_-]?key|token)' },
    @{ id = 'DOMAIN-SHARES';  sev = 'High';   src = 'MS-1211'; title = 'Access to domain controller shares (IPC$, NETLOGON, SYSVOL)';
       re = '\\\\[^\\\s"]+\\(IPC\$|NETLOGON\b|SYSVOL\b)' },
    @{ id = 'DOMAIN-DISCOVERY'; sev = 'Medium'; src = 'MS-1211, ESN'; title = 'Domain discovery command';
       re = 'nltest\s+/(dclist|dsgetdc|domain_trusts)|net\s+group\s+"?(domain admins|enterprise admins|domain controllers)|net\s+view\s+/domain|\bdsquery\b|Get-AD(Domain|Computer|User|Group)|\[System\.DirectoryServices|nslookup\s+.*_ldap\._tcp|cpassword' },
    @{ id = 'POTATO';         sev = 'High';   src = 'MS-1211, Huntress'; title = 'Privilege escalation tool (GodPotato, PrintSpoofer and similar)';
       re = 'godpotato|printspoofer|juicypotato|sweetpotato|efspotato|roguepotato|badpotato|\bgp(-net4)?\.exe\b' },
    @{ id = 'REDIS-PROBE';    sev = 'Medium'; src = 'MS-1211'; title = 'Redis probe';
       re = 'redis-cli|\bredis\b.{0,80}\b(auth|ping|info|config)\b|[:\s,]6379\b' },
    @{ id = 'WEBSHELL-WRITE'; sev = 'High';   src = 'MS-1211, MS-1125'; title = 'Script file written into a web or Office Web Apps folder';
       re = '(>|out-file|set-content|add-content|writealltext|copy|move|\bcp\b|\bmv\b|certutil|invoke-webrequest|\biwr\b|downloadfile|-outfile).{0,300}(\\sh\d*\.aspx|\\(cmd|shell|s|x|t|1)\d*\.as[hp]x|office web apps|inetpub\\wwwroot\\[^\s"]+\.as[hp]x)' },
    @{ id = 'WEBHOOK-RELAY';  sev = 'Medium'; src = 'MS-1125'; title = 'Webhook / file-sharing relay used to deliver scripts or return output';
       re = 'webhook\.site|\.nip\.io\b|\.sslip\.io\b|files\.catbox\.moe|filebin\.net|transfer\.sh|pipedream\.net|requestbin|interact\.sh|oast\.(fun|pro|live|site|online|me)' },
    @{ id = 'SECRET-FILE';    sev = 'Low';    src = 'MS-1125'; title = 'Read of a credential or secret file';
       re = '\\\.aws\\credentials|\\\.azure\\|\\\.kube\\config|\\\.ssh\\id_|\bid_rsa\b|\\\.env\b|\\\.claude\\|\\\.codex\\|/etc/shadow|unattend\.xml|\\\.git-credentials|\\\.docker\\config\.json|azureProfile\.json|msal_token_cache' },
    @{ id = 'ENCODED-PS';     sev = 'Medium'; src = 'ESN'; title = 'Hidden or encoded PowerShell';
       re = '-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden.{0,80}-(e|ec|enc|encodedcommand)\b' },
    @{ id = 'ARTEX-PANEL-KIT'; sev = 'High';  src = 'ESN'; title = 'ARTEX panel kit (WinWatchdog task / winsvc.exe / zoom.exe side-load)';
       re = '\bWinWatchdog\b|ProgramData\\winsvc\.exe|\\Temp\\W\d{6,}\\(zoom\.exe|WINMM\.dll)' },
    @{ id = 'IOC-ADDRESS';    sev = 'High';   src = 'ESN'; title = 'Published ARTEX infrastructure address';
       re = '179\.43\.140\.215|179\.43\.175\.22' }
)

# Secret-file kinds for the "three or more kinds in 10 minutes" rule (MS-1125 hunting query)
$script:SecretKinds = [ordered]@{
    aws = '\.aws[\\/]|aws_access_key|aws_secret'; azure = '\.azure[\\/]|azureProfile|msal_token_cache'; kube = '\.kube[\\/]'
    ssh = '\.ssh[\\/]|id_rsa|id_ed25519|\.pem\b|\.ppk\b'; env = '(^|[\\/\s])\.env\b|DATABASE_URL'; webconfig = 'web\.config|machine\.config|machinekey'
    vault = 'vault'; git = '\.git-credentials'; ai = '\.claude[\\/]|\.codex[\\/]'; unattend = 'unattend\.xml|sysprep'
}

# Processes counted for the machine-pace burst rule (MS-1125: web server spawning shell or download tools)
$script:ShellImages = '\\(cmd|powershell|pwsh|wscript|cscript|mshta|certutil|bitsadmin|curl|wget|rundll32|regsvr32|whoami|net1?|nltest|ipconfig|tasklist|netstat|systeminfo|hostname|route|reg|schtasks|findstr|sc|wmic|query|quser|arp|nslookup|ping)\.exe$'

# HTTP user agents (SRC: enrich.go "artex-enrich/1.0", Norma webfetch "norma/0.4"; MS-1125; RL)
$script:UaRules = @(
    @{ re = '^artex-enrich/';               sev = 'High';   why = 'ARTEX asset-enrichment request (artex-enrich/*)'; src = 'MS-1125, SRC' },
    @{ re = '^norma/';                      sev = 'High';   why = 'ARTEX agent web-fetch tool (norma/*)'; src = 'MS-1125, SRC (fork)' },
    @{ re = '\(ARTEX\)';                    sev = 'High';   why = 'User agent names ARTEX'; src = 'RL' },
    @{ re = '^artex-';                      sev = 'High';   why = 'ARTEX component user agent (artex-*)'; src = 'SRC' },
    @{ re = 'spa-api-recon';                sev = 'Medium'; why = 'AntiFox (ARTEX derivative) recon spider'; src = 'RL' }
)
$script:IocIps = @{ '179.43.140.215' = 'ARTEX panel (eSentire)'; '179.43.175.22' = 'FleetAgent C2 deployed by ARTEX panel (eSentire)' }

# Web-shell file names
$script:ShellNameRe = '^(sh|shell|cmd|s|x|t)\d{0,3}\.as[hpm]x$'

function Add-Finding {
    param([string]$Category, [string]$Severity, [string]$Title, [string]$Detail, [string]$Evidence = '', [string]$Source = '')
    if ($Evidence.Length -gt 600) { $Evidence = $Evidence.Substring(0, 600) + ' ...' }
    $script:Findings.Add([pscustomobject]@{
        Category = $Category; Severity = $Severity; Title = $Title; Detail = $Detail; Evidence = $Evidence; Source = $Source
    })
}

# --------------------------------------------------------------------------------------------
# Pure helpers (unit-tested in tests/run-tests.ps1 on any OS)
# --------------------------------------------------------------------------------------------
function ConvertTo-CleanVersion {
    param([string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $m = [regex]::Match($Text, '(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?')
    if (-not $m.Success) { return $null }
    $rev = 0; if ($m.Groups[4].Success) { $rev = [int]$m.Groups[4].Value }
    return New-Object version ([int]$m.Groups[1].Value), ([int]$m.Groups[2].Value), ([int]$m.Groups[3].Value), $rev
}

function Get-NetFxFamily {
    param([int]$Release)
    if ($Release -ge 533320) { return '4.8.1' }
    if ($Release -ge 528040) { return '4.8' }
    if ($Release -ge 394802) { return '4.7' }
    if ($Release -gt 0)      { return 'unsupported' }
    return 'none'
}

function Test-V4Fixed {
    <# 'Fixed' | 'Vulnerable' | 'Unknown' for a System.Web.dll ProductVersion (CVE-2026-142748). #>
    param([string]$ProductVersion, [string]$Family)
    $v = ConvertTo-CleanVersion $ProductVersion
    if ($null -eq $v) { return 'Unknown' }
    if ($Family -eq 'unsupported') { return 'Vulnerable' }
    if (-not $script:FixedV4.ContainsKey($Family)) {
        if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 9000) { $Family = '4.8.1' }
        elseif ($v.Major -eq 4 -and $v.Minor -eq 8) { $Family = '4.8' }
        elseif ($v.Major -eq 4 -and $v.Minor -in 6, 7) { $Family = '4.7' }
        else { return 'Unknown' }
    }
    $fixed = $script:FixedV4[$Family]
    if ($Family -eq '4.8' -and $v.Build -ge 9000) { $fixed = $script:FixedV4['4.8.1'] }
    if ($v.Major -eq 4 -and $v.Minor -eq 8 -and $v.Build -ge 10000) { $fixed = [version]'4.8.10011.0' }
    if ($v -ge $fixed) { return 'Fixed' } else { return 'Vulnerable' }
}

function Get-OobStatus {
    <# Status of the 10 Dec 2026 out-of-band IIS update (CVE-2026-105519) for an OS build.
       Returns Patched | Vulnerable | RestartPending | Unknown | NoFix | Unlisted plus KB and fixed build. #>
    param([int]$Build, [int]$Ubr, [bool]$IsServer, [string[]]$InstalledKbs = @())
    $r = [ordered]@{ Status = 'Unknown'; Kb = ''; FixedBuild = '' }
    if ($Build -gt 0 -and $Build -le 9600) { $r.Status = 'NoFix'; return [pscustomobject]$r }
    $e = $script:OobFixes | Where-Object { $_.Build -eq $Build -and ($null -eq $_.Server -or $_.Server -eq $IsServer) } | Select-Object -First 1
    if (-not $e) { if ($Build -gt 0 -and $Build -lt 28000) { $r.Status = 'Unlisted' }; return [pscustomobject]$r }
    $r.Kb = $e.Kb; $r.FixedBuild = '{0}.{1}' -f $Build, $e.Fixed
    $kbs = @($InstalledKbs | ForEach-Object { "$_".ToUpper() })
    if ($Ubr -ge $e.Fixed) { $r.Status = 'Patched'; return [pscustomobject]$r }
    # Hotpatch builds sit below the regular fixed build, so a build in that range needs the hotpatch KB as proof.
    # The previous regular (8 Dec) build is above the hotpatch build but is not fixed.
    if ($e.Hotpatch -and $Ubr -ge $e.HotFixed -and $Ubr -ne $e.PrevRegular) {
        if ($kbs -contains $e.Hotpatch) { $r.Status = 'Patched'; $r.Kb = $e.Hotpatch; $r.FixedBuild = '{0}.{1}' -f $Build, $e.HotFixed }
        else { $r.Status = 'Unknown' }
        return [pscustomobject]$r
    }
    if ($kbs -contains $e.Kb) { $r.Status = 'RestartPending' } else { $r.Status = 'Vulnerable' }
    return [pscustomobject]$r
}

function Get-ExposureWindow {
    <# Was the server unpatched for NemesIIS after mass exploitation began?
       Returns 'NotPatched' | 'PatchedLate' | 'PatchedBefore' | 'Unknown'. #>
    param([string]$PatchState, $FixFileTime)
    if ($PatchState -eq 'Vulnerable') { return 'NotPatched' }
    if ($PatchState -ne 'Fixed' -or $null -eq $FixFileTime) { return 'Unknown' }
    $t = [datetime]$FixFileTime
    if ($t.ToUniversalTime() -gt $script:MassExploitStart) { return 'PatchedLate' }
    return 'PatchedBefore'
}

function Test-CommandLine {
    <# Returns the command rules matched by one command line (or script block). #>
    param([string]$CommandLine)
    $hits = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return @() }
    foreach ($r in $script:CommandRules) {
        if ([regex]::IsMatch($CommandLine, $r.re, 'IgnoreCase')) {
            if ($r.id -eq 'ARTEX-NAME' -and @($hits | Where-Object { $_.id -like 'ARTEX-*' }).Count) { continue }
            $hits.Add($r)
        }
    }
    return $hits.ToArray()
}

function Get-SecretKinds {
    param([string]$CommandLine)
    $k = @()
    foreach ($name in $script:SecretKinds.Keys) {
        if ([regex]::IsMatch($CommandLine, $script:SecretKinds[$name], 'IgnoreCase')) { $k += $name }
    }
    return ,$k
}

function Test-IsWebWorker {
    param([string]$Image)
    return [regex]::IsMatch("$Image", '(^|\\|/)(w3wp|php-cgi|php-fpm|httpd|tomcat\d*|java|nginx|apache2?)(\.exe)?$', 'IgnoreCase')
}

function ConvertTo-ProcessEvent {
    param($Time, [string]$ParentImage, [string]$Image, [string]$CommandLine, [string]$Source = '', [string]$User = '')
    $t = $null
    if ($Time -is [datetime]) { $t = $Time } else { try { $t = [datetime]::Parse("$Time", [Globalization.CultureInfo]::InvariantCulture) } catch { $t = $null } }
    [pscustomobject]@{ Time = $t; ParentImage = "$ParentImage"; Image = "$Image"; CommandLine = "$CommandLine"; Source = $Source; User = $User }
}

function Import-ProcessEventsCsv {
    param([string]$Path)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in (Import-Csv -LiteralPath $Path)) {
        $names = @($r.PSObject.Properties.Name)
        $get = { param($cands) foreach ($c in $cands) { if ($names -contains $c -and $r.$c) { return $r.$c } }; '' }
        $out.Add((ConvertTo-ProcessEvent -Time (& $get @('TimeCreated', 'Timestamp', 'UtcTime', 'Time', '@timestamp')) `
            -ParentImage (& $get @('ParentImage', 'ParentProcessName', 'InitiatingProcessFileName', 'ParentBaseFileName')) `
            -Image (& $get @('Image', 'NewProcessName', 'FileName', 'ImageFileName', 'ProcessName')) `
            -CommandLine (& $get @('CommandLine', 'ProcessCommandLine', 'ScriptBlockText')) `
            -Source ("csv:{0}" -f (Split-Path -Leaf $Path)) -User (& $get @('User', 'AccountName', 'UserName'))))
    }
    return ,$out
}

function Invoke-ProcessAnalysis {
    <# Applies command rules and sequence rules to process events. Adds findings; returns a summary. #>
    param($Events, [int]$BurstThreshold = 10, [int]$BurstMinutes = 5)
    $ev = @($Events | Where-Object { $_ -and ($null -eq $_.Time -or $_.Time -ge $Since) } | Sort-Object { if ($_.Time) { $_.Time } else { [datetime]::MinValue } })
    $sum = [ordered]@{ Events = $ev.Count; RuleHits = 0; WebWorkerChildren = 0; MaxBurst = 0; VbcChains = 0; SecretSweeps = 0 }
    $grouped = @{}
    foreach ($e in $ev) {
        $fromWeb = Test-IsWebWorker $e.ParentImage
        if ($fromWeb) { $sum.WebWorkerChildren++ }
        foreach ($h in @(Test-CommandLine $e.CommandLine)) {
            $sev = $h.sev
            # Context upgrade: discovery / secret search / redis / encoded PS launched by a web worker is post-exploitation
            if ($fromWeb -and $sev -eq 'Medium') { $sev = 'High' }
            if ($fromWeb -and $sev -eq 'Low') { $sev = 'Medium' }
            $key = "$($h.id)|$sev"
            if (-not $grouped.ContainsKey($key)) { $grouped[$key] = @{ rule = $h; sev = $sev; n = 0; first = $e } }
            $grouped[$key].n++
            $sum.RuleHits++
        }
    }
    foreach ($g in $grouped.Values) {
        $e = $g.first
        $when = ''; if ($e.Time) { $when = $e.Time.ToString('yyyy-MM-dd HH:mm:ss') }
        Add-Finding 'Activity' $g.sev $g.rule.title ("{0} matching event(s). First at {1}, parent {2}." -f $g.n, $when, $(if ($e.ParentImage) { Split-Path -Leaf $e.ParentImage } else { 'unknown' })) ("[{0}] {1}" -f $e.Source, $e.CommandLine) $g.rule.src
    }

    # Machine-pace burst: >= threshold shell/download processes from a web worker within N minutes (MS-1125)
    $web = @($ev | Where-Object { $_.Time -and (Test-IsWebWorker $_.ParentImage) -and [regex]::IsMatch($_.Image, $script:ShellImages, 'IgnoreCase') })
    $j = 0; $best = 0; $bestStart = $null
    for ($i = 0; $i -lt $web.Count; $i++) {
        while ($web[$i].Time - $web[$j].Time -gt [timespan]::FromMinutes($BurstMinutes)) { $j++ }
        $n = $i - $j + 1
        if ($n -gt $best) { $best = $n; $bestStart = $web[$j].Time }
    }
    $sum.MaxBurst = $best
    if ($best -ge $BurstThreshold) {
        Add-Finding 'Activity' 'High' 'Machine-pace command burst from the IIS worker process' ("{0} shell or download processes started by a web worker within {1} minutes (threshold {2}). Agentic frameworks such as ARTEX run commands at this pace; a person at a keyboard rarely does." -f $best, $BurstMinutes, $BurstThreshold) ("window starting {0:yyyy-MM-dd HH:mm:ss}" -f $bestStart) 'MS-1125, BD'
    }

    # w3wp -> vbc.exe (runtime compile) followed within 10 s by a shell from w3wp (MS-1211 server A)
    $vbc = @($ev | Where-Object { $_.Time -and (Test-IsWebWorker $_.ParentImage) -and $_.Image -match '\\(vbc|csc)\.exe$' })
    foreach ($v in $vbc) {
        $next = @($web | Where-Object { $_.Time -ge $v.Time -and $_.Time -le $v.Time.AddSeconds(10) -and $_.Image -match '\\(cmd|powershell)\.exe$' })
        if ($next.Count) {
            $sum.VbcChains++
            if ($sum.VbcChains -le 3) {
                Add-Finding 'Activity' 'Critical' 'NemesIIS exploit chain: w3wp.exe compiled code (vbc/csc) then started a shell' 'Microsoft saw this exact chain before ARTEX ran "cmd /c echo artex-7421". Treat the server as compromised.' ("{0:yyyy-MM-dd HH:mm:ss} {1} -> {2}" -f $v.Time, (Split-Path -Leaf $v.Image), $next[0].CommandLine) 'MS-1211'
            }
        }
    }

    # Three or more kinds of secret files referenced within 10 minutes (MS-1125)
    $sk = @($ev | Where-Object { $_.Time } | ForEach-Object { $k = Get-SecretKinds $_.CommandLine; if ($k.Count) { [pscustomobject]@{ T = $_.Time; K = $k; C = $_.CommandLine } } })
    for ($i = 0; $i -lt $sk.Count; $i++) {
        $win = @($sk | Where-Object { $_.T -ge $sk[$i].T -and $_.T -le $sk[$i].T.AddMinutes(10) })
        $kinds = @($win | ForEach-Object { $_.K } | Sort-Object -Unique)
        if ($kinds.Count -ge 3) {
            $sum.SecretSweeps++
            Add-Finding 'Activity' 'High' 'Secret sweep: three or more kinds of credential files touched within 10 minutes' ('Kinds: {0}. ARTEX worker agents read secrets in rapid succession (Microsoft).' -f ($kinds -join ', ')) $sk[$i].C 'MS-1125'
            break
        }
    }
    return [pscustomobject]$sum
}

function Find-NumberedShells {
    <# Names that form an incrementing series of script files (e.g. sh1.aspx, sh2.aspx, sh3.aspx). #>
    param([string[]]$Names)
    $groups = @{}
    foreach ($n in $Names) {
        $m = [regex]::Match($n, '^([A-Za-z_-]{1,12}?)(\d{1,4})\.(aspx|ashx|asmx|asp|php|jsp)$', 'IgnoreCase')
        if ($m.Success) {
            $k = ($m.Groups[1].Value + '|' + $m.Groups[3].Value).ToLower()
            if (-not $groups.ContainsKey($k)) { $groups[$k] = New-Object System.Collections.Generic.List[int] }
            $groups[$k].Add([int]$m.Groups[2].Value)
        }
    }
    $out = @()
    foreach ($k in $groups.Keys) {
        $nums = @($groups[$k] | Sort-Object -Unique)
        if ($nums.Count -ge 3) {
            $consec = 1; $bestRun = 1
            for ($i = 1; $i -lt $nums.Count; $i++) { if ($nums[$i] -eq $nums[$i - 1] + 1) { $consec++; if ($consec -gt $bestRun) { $bestRun = $consec } } else { $consec = 1 } }
            if ($bestRun -ge 3) { $p = $k.Split('|'); $out += ('{0}<n>.{1} ({2})' -f $p[0], $p[1], ($nums -join ',')) }
        }
    }
    return ,$out
}

function Get-SecretInventory {
    <# Lists secrets in one config file by NAME only (never values). #>
    param([string]$Path)
    $r = [ordered]@{ Path = $Path; Parsed = $false; ExplicitMachineKey = $false; MachineKeyAlgorithm = ''; ConnectionStrings = @(); SecretSettings = @(); VaultReferences = 0 }
    try { $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop } catch { return [pscustomobject]$r }
    try { [xml]$x = ($raw -replace '\sxmlns="[^"]*"', ''); $r.Parsed = $true } catch { $x = $null }
    if ($x) {
        $mk = $x.SelectSingleNode('//system.web/machineKey')
        if ($mk) {
            $vk = $mk.GetAttribute('validationKey'); $dk = $mk.GetAttribute('decryptionKey')
            if (($vk -and $vk -notmatch '^AutoGenerate') -or ($dk -and $dk -notmatch '^AutoGenerate')) { $r.ExplicitMachineKey = $true }
            $r.MachineKeyAlgorithm = $mk.GetAttribute('validation')
        }
        $r.ConnectionStrings = @($x.SelectNodes('//connectionStrings/add') | ForEach-Object { $_.GetAttribute('name') } | Where-Object { $_ })
        $r.SecretSettings = @($x.SelectNodes('//appSettings/add') | Where-Object { $_.GetAttribute('key') -match '(?i)(secret|password|passwd|pwd|token|apikey|api_key|api-key|clientsecret|client_secret|accesskey|access_key|privatekey|connection|sas|vault|signingkey|jwt)' } | ForEach-Object { $_.GetAttribute('key') })
    }
    $r.VaultReferences = ([regex]::Matches($raw, '(?i)vault|\bhv[sbr]\.[A-Za-z0-9_-]{8,}|VAULT_TOKEN')).Count
    return [pscustomobject]$r
}

# ---------------------------------------------------------------------------------- web logs
function ConvertFrom-W3CLine {
    param([string]$Line, [string[]]$Fields)
    $parts = $Line -split ' '
    if ($parts.Count -lt $Fields.Count) { return $null }
    $h = @{}
    for ($i = 0; $i -lt $Fields.Count; $i++) { $h[$Fields[$i]] = $parts[$i] }
    $ua = ''; if ($h.ContainsKey('cs(User-Agent)')) { $ua = ($h['cs(User-Agent)'] -replace '\+', ' ') }
    $t = $null; if ($h.ContainsKey('date') -and $h.ContainsKey('time')) { try { $t = [datetime]::ParseExact("$($h['date']) $($h['time'])", 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } catch { } }
    $st = 0; if ($h.ContainsKey('sc-status')) { [int]::TryParse($h['sc-status'], [ref]$st) | Out-Null }
    $q = ''; if ($h.ContainsKey('cs-uri-query') -and $h['cs-uri-query'] -ne '-') { $q = $h['cs-uri-query'] }
    [pscustomobject]@{ Time = $t; Client = $(if ($h.ContainsKey('c-ip')) { $h['c-ip'] } else { '' }); Method = $(if ($h.ContainsKey('cs-method')) { $h['cs-method'] } else { '' })
        Path = $(if ($h.ContainsKey('cs-uri-stem')) { $h['cs-uri-stem'] } else { '' }); Query = $q; Status = $st; UserAgent = $ua }
}

function ConvertFrom-CombinedLine {
    param([string]$Line)
    $m = [regex]::Match($Line, '^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+)[^"]*" (\d{3}) \S+(?: "[^"]*" "([^"]*)")?')
    if (-not $m.Success) { return $null }
    $t = $null; try { $t = [datetime]::ParseExact(($m.Groups[2].Value -replace ' [+-]\d{4}$', ''), 'dd/MMM/yyyy:HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } catch { }
    $u = $m.Groups[4].Value; $path = $u; $q = ''
    $ix = $u.IndexOf('?'); if ($ix -ge 0) { $path = $u.Substring(0, $ix); $q = $u.Substring($ix + 1) }
    [pscustomobject]@{ Time = $t; Client = $m.Groups[1].Value; Method = $m.Groups[3].Value; Path = $path; Query = $q; Status = [int]$m.Groups[5].Value; UserAgent = $m.Groups[6].Value }
}

function Read-LogLines {
    param([string]$Path)
    if ($Path -match '\.gz$') {
        $fs = [IO.File]::OpenRead($Path)
        try {
            $gz = New-Object IO.Compression.GZipStream($fs, [IO.Compression.CompressionMode]::Decompress)
            $sr = New-Object IO.StreamReader($gz)
            while ($null -ne ($l = $sr.ReadLine())) { $l }
            $sr.Close()
        } finally { $fs.Close() }
    } else {
        Get-Content -LiteralPath $Path -ReadCount 0 -ErrorAction Stop | ForEach-Object { $_ }
    }
}

function Test-WebRequest {
    <# Returns rule hits for one parsed web request. #>
    param($Req)
    $hits = @()
    foreach ($u in $script:UaRules) {
        if ($Req.UserAgent -and [regex]::IsMatch($Req.UserAgent, $u.re, 'IgnoreCase')) { $hits += @{ sev = $u.sev; why = $u.why; src = $u.src } ; break }
    }
    if ($script:IocIps.ContainsKey($Req.Client)) { $hits += @{ sev = 'High'; why = 'Request from ' + $script:IocIps[$Req.Client]; src = 'ESN' } }
    $leaf = ($Req.Path -split '/')[-1]
    if ($leaf -and [regex]::IsMatch($leaf, $script:ShellNameRe, 'IgnoreCase') -and $Req.Status -ge 200 -and $Req.Status -lt 400) {
        $hits += @{ sev = 'High'; why = "Successful request to a short web-shell name ($leaf)"; src = 'MS-1211, MS-1125' }
    }
    if ("$($Req.Path)?$($Req.Query)" -match '(?i)\bartex-\d{3,}\b|ARTEX-(P\d+|FLEET|AVK)') { $hits += @{ sev = 'High'; why = 'ARTEX marker in the request'; src = 'MS-1211, ESN' } }
    return $hits
}

function Get-ScanBursts {
    <# Clients with >= PathThreshold distinct paths and >= ErrorThreshold 4xx in one minute (MS-1125 Sentinel query). #>
    param($Requests, [int]$PathThreshold = 100, [int]$ErrorThreshold = 50)
    $b = @{}
    foreach ($r in $Requests) {
        if (-not $r.Time) { continue }
        $k = '{0}|{1:yyyy-MM-dd HH:mm}' -f $r.Client, $r.Time
        if (-not $b.ContainsKey($k)) { $b[$k] = @{ paths = New-Object 'System.Collections.Generic.HashSet[string]'; err = 0 } }
        [void]$b[$k].paths.Add($r.Path)
        if ($r.Status -ge 400 -and $r.Status -lt 500) { $b[$k].err++ }
    }
    $out = @()
    foreach ($k in $b.Keys) {
        if ($b[$k].paths.Count -ge $PathThreshold -and $b[$k].err -ge $ErrorThreshold) {
            $p = $k.Split('|'); $out += [pscustomobject]@{ Client = $p[0]; Minute = $p[1]; Paths = $b[$k].paths.Count; Errors = $b[$k].err }
        }
    }
    return @($out | Sort-Object Minute)
}

function Invoke-LogAnalysis {
    param([string[]]$Paths)
    $files = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Paths) {
        if (-not $p) { continue }
        if (Test-Path -LiteralPath $p -PathType Container) {
            Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '\.(log|txt|gz)$|access' -and $_.LastWriteTime -ge $Since.AddDays(-1) } | ForEach-Object { $files.Add($_.FullName) }
        } elseif (Test-Path -LiteralPath $p) { $files.Add((Resolve-Path -LiteralPath $p).Path) }
    }
    $sum = [ordered]@{ Files = $files.Count; Lines = 0; Requests = 0; Hits = 0; Bursts = 0 }
    $agg = @{}; $reqs = New-Object System.Collections.Generic.List[object]
    foreach ($f in $files) {
        $fields = $null
        try {
            foreach ($line in (Read-LogLines $f)) {
                $sum.Lines++
                if ($sum.Lines -gt $MaxLogLines) { break }
                if ($line.StartsWith('#')) { if ($line.StartsWith('#Fields:')) { $fields = ($line.Substring(8).Trim() -split ' ') }; continue }
                if ($fields) { $r = ConvertFrom-W3CLine $line $fields } else { $r = ConvertFrom-CombinedLine $line }
                if (-not $r) { continue }
                if ($r.Time -and $r.Time -lt $Since) { continue }
                $sum.Requests++
                $reqs.Add([pscustomobject]@{ Time = $r.Time; Client = $r.Client; Path = $r.Path; Status = $r.Status })
                foreach ($h in (Test-WebRequest $r)) {
                    $sum.Hits++
                    $k = "$($h.why)|$($h.sev)"
                    if (-not $agg.ContainsKey($k)) { $agg[$k] = @{ h = $h; n = 0; clients = New-Object 'System.Collections.Generic.HashSet[string]'; first = $r; file = $f } }
                    $agg[$k].n++; [void]$agg[$k].clients.Add($r.Client)
                }
            }
        } catch { $script:Notes.Add("Could not read log $f : $($_.Exception.Message)") }
    }
    foreach ($a in $agg.Values) {
        $r = $a.first
        Add-Finding 'Web logs' $a.h.sev $a.h.why ("{0} request(s) from {1} client(s): {2}" -f $a.n, $a.clients.Count, ((@($a.clients) | Select-Object -First 8) -join ', ')) ("{0} {1} {2} {3}{4} {5} UA={6} ({7})" -f $r.Time, $r.Client, $r.Method, $r.Path, $(if ($r.Query) { '?' + $r.Query } else { '' }), $r.Status, $r.UserAgent, (Split-Path -Leaf $a.file)) $a.h.src
    }
    $bursts = Get-ScanBursts $reqs
    $sum.Bursts = @($bursts).Count
    if ($sum.Bursts) {
        $top = $bursts | Select-Object -First 5 | ForEach-Object { '{0} at {1} ({2} paths, {3} 4xx)' -f $_.Client, $_.Minute, $_.Paths, $_.Errors }
        Add-Finding 'Web logs' 'Medium' 'Machine-speed scanning burst' ("{0} client-minute(s) with 100+ distinct paths and 50+ client errors. Matches Microsoft's ARTEX hunting threshold; also matches ordinary scanners, so review the client." -f $sum.Bursts) ($top -join '; ') 'MS-1125'
    }
    return [pscustomobject]$sum
}

function Get-Verdict {
    param([hashtable]$State, $Findings)
    $sev = @($Findings | ForEach-Object { $_.Severity })
    if ($sev -contains 'Critical' -or $sev -contains 'High') {
        if (@($Findings | Where-Object { $_.Severity -in 'Critical', 'High' -and $_.Category -ne 'Patch' -and $_.Category -ne 'Secrets' }).Count) {
            return @{ Code = 3; Text = 'ARTEX OR COMPROMISE INDICATORS FOUND: isolate, preserve evidence, follow advisory section 6' }
        }
    }
    if (@($Findings | Where-Object { $_.Severity -eq 'Medium' -and $_.Category -notin 'Patch', 'Secrets' }).Count) {
        return @{ Code = 2; Text = 'SUSPICIOUS ACTIVITY: review the medium findings below' }
    }
    if ($State.Patch -eq 'Vulnerable' -or $State.Oob -eq 'Vulnerable' -or $State.RebootPending -or $State.Oob -eq 'NoFix') {
        return @{ Code = 1; Text = 'NO ARTEX INDICATORS, BUT THE SERVER IS VULNERABLE OR NEEDS A RESTART' }
    }
    if ($State.HostChecked -and $State.Patch -eq 'Unknown' -and $State.IisInstalled) {
        return @{ Code = 4; Text = 'UNDETERMINED: patch state could not be read' }
    }
    if (-not $State.HostChecked -and -not $State.Analysed) { return @{ Code = 4; Text = 'UNDETERMINED: nothing was analysed' } }
    return @{ Code = 0; Text = 'NO ARTEX INDICATORS FOUND in the data checked' }
}

# --------------------------------------------------------------------------------------------
# Host checks (Windows only)
# --------------------------------------------------------------------------------------------
function Get-RegValue { param($Path, $Name) try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null } }

function Get-IisApps {
    param([string]$ConfigPath)
    $out = @()
    try { [xml]$x = Get-Content -LiteralPath $ConfigPath -Raw -ErrorAction Stop } catch { return $out }
    foreach ($s in $x.SelectNodes('//system.applicationHost/sites/site')) {
        foreach ($a in $s.SelectNodes('application')) {
            $vd = $a.SelectSingleNode('virtualDirectory[@path="/"]'); if (-not $vd) { $vd = $a.SelectSingleNode('virtualDirectory') }
            $phys = ''; if ($vd) { $phys = [Environment]::ExpandEnvironmentVariables($vd.GetAttribute('physicalPath')) }
            $out += [pscustomobject]@{ Site = $s.GetAttribute('name'); App = $a.GetAttribute('path'); PhysicalPath = $phys; AppPool = $a.GetAttribute('applicationPool') }
        }
    }
    $logDir = $x.SelectSingleNode('//system.applicationHost/sites/siteDefaults/logFile')
    if ($logDir -and $logDir.GetAttribute('directory')) { $script:IisLogDir = [Environment]::ExpandEnvironmentVariables($logDir.GetAttribute('directory')) }
    return $out
}

function Invoke-PatchChecks {
    param([hashtable]$State)
    $cv = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $build = [int](Get-RegValue $cv 'CurrentBuildNumber'); $ubr = [int](Get-RegValue $cv 'UBR')
    $State.Os = ('{0} {1} (build {2}.{3})' -f (Get-RegValue $cv 'ProductName'), (Get-RegValue $cv 'DisplayVersion'), $build, $ubr).Trim()
    $isServer = ((Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions' 'ProductType') -ne 'WinNT')
    $kbs = @(); try { $kbs = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop | ForEach-Object { $_.HotFixID }) } catch { $script:Notes.Add('Could not list installed updates.') }

    $fam = Get-NetFxFamily ([int](Get-RegValue 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' 'Release'))
    $states = @(); $fixTime = $null
    foreach ($fw in 'Framework64', 'Framework') {
        $dll = Join-Path $env:WINDIR "Microsoft.NET\$fw\v4.0.30319\System.Web.dll"
        if (Test-Path -LiteralPath $dll) {
            $fi = Get-Item -LiteralPath $dll
            $st = Test-V4Fixed $fi.VersionInfo.ProductVersion $fam
            $states += $st
            $State.SystemWeb += ('{0} {1} [{2}]' -f $fi.VersionInfo.ProductVersion, $fw, $st)
            if ($st -eq 'Fixed' -and ($null -eq $fixTime -or $fi.LastWriteTime -gt $fixTime)) { $fixTime = $fi.LastWriteTime }
        }
    }
    if ($states -contains 'Vulnerable') { $State.Patch = 'Vulnerable' } elseif ($states -contains 'Fixed') { $State.Patch = 'Fixed' } elseif (-not $states) { $State.Patch = 'NotInstalled' }
    if ($State.Patch -eq 'Vulnerable') { Add-Finding 'Patch' 'Critical' 'NemesIIS (CVE-2026-142748) .NET Framework fix missing' 'Install the 8 December 2026 .NET Framework update and restart. Use NemesIIS-Check.ps1 for the full patch and exposure check.' ($State.SystemWeb -join '; ') 'Microsoft' }

    $oob = Get-OobStatus -Build $build -Ubr $ubr -IsServer $isServer -InstalledKbs $kbs
    $State.Oob = $oob.Status
    switch ($oob.Status) {
        'Vulnerable'     { Add-Finding 'Patch' 'High' "Out-of-band IIS update $($oob.Kb) missing (CVE-2026-105519)" "Install it and restart. Fixed build $($oob.FixedBuild)." $State.Os 'Microsoft' }
        'RestartPending' { Add-Finding 'Patch' 'High' "$($oob.Kb) installed but not active" 'Restart the server.' $State.Os 'Microsoft' }
        'NoFix'          { Add-Finding 'Patch' 'Critical' 'Windows Server 2012 / 2012 R2: no update exists' 'Take the IIS sites off the internet or behind a VPN, and migrate.' $State.Os 'Microsoft, Huntress' }
        'Unknown'        { $script:Notes.Add("CVE-2026-105519 status could not be decided for $($State.Os). Confirm $($oob.Kb) or its hotpatch in Windows Update history.") }
    }

    $pending = @()
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $pending += 'CBS RebootPending' }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $pending += 'WindowsUpdate RebootRequired' }
    try { $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime; if ($fixTime -and $fixTime -gt $boot) { $pending += 'System.Web.dll replaced after last boot' } } catch { }
    if ($pending) { $State.RebootPending = $true; Add-Finding 'Patch' 'High' 'Restart required before the fixes are active' 'Restarting IIS alone is not enough (Huntress).' ($pending -join '; ') 'Microsoft, Huntress' }

    $State.Exposure = Get-ExposureWindow $State.Patch $fixTime
    if ($State.Exposure -in 'NotPatched', 'PatchedLate') {
        $State.RotateRequired = $true
        $when = ''; if ($fixTime) { $when = " The fix was installed at $($fixTime.ToString('yyyy-MM-dd HH:mm'))." }
        Add-Finding 'Secrets' 'High' 'Machine keys and application secrets must be treated as stolen' ("This server was unpatched after mass exploitation began (09 Dec 2026 07:33 UTC).$when ARTEX hunts machineKey values and secrets so access survives patching. If the server was reachable from the internet, rotate every key listed under 'Secrets to rotate' (advisory section 6.3).") '' 'MS-1211, Sophos'
    }
}

function Invoke-FileChecks {
    param([hashtable]$State, $Apps)
    $roots = New-Object System.Collections.Generic.List[string]
    foreach ($a in $Apps) { if ($a.PhysicalPath -and (Test-Path -LiteralPath $a.PhysicalPath)) { $roots.Add($a.PhysicalPath) } }
    foreach ($p in @("$env:SystemDrive\inetpub\wwwroot", "$env:ProgramFiles\Microsoft Office Web Apps", "$env:ProgramFiles\Microsoft Office Online Server", "$env:ProgramFiles\Common Files\microsoft shared\Web Server Extensions")) {
        if ($p -and (Test-Path -LiteralPath $p)) { $roots.Add($p) }
    }
    $roots = @($roots | Sort-Object -Unique)
    $State.WebRoots = $roots
    $n = 0; $recent = @(); $names = @()
    foreach ($r in $roots) {
        foreach ($f in (Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue -Include *.aspx, *.ashx, *.asmx, *.asp, *.config, *.dll, *.exe)) {
            $n++; if ($n -gt $MaxFiles) { $script:Notes.Add("File scan stopped at $MaxFiles files (-MaxFiles)."); break }
            $names += $f.Name
            $isOwa = $f.FullName -match '(?i)Office Web Apps|Office Online Server'
            if ($f.Name -match $script:ShellNameRe) {
                $sev = 'High'; if ($f.LastWriteTime -lt $Since -and $f.CreationTime -lt $Since) { $sev = 'Medium' }
                Add-Finding 'Files' $sev "Short web-shell name in a web folder: $($f.Name)" $(if ($isOwa) { 'Microsoft saw ARTEX write sh.aspx under an Office Web Apps web root.' } else { 'Microsoft saw ARTEX write sh.aspx; incident reports list sh/cmd/shell<n>.aspx shells.' }) ("{0}  created {1:yyyy-MM-dd HH:mm} modified {2:yyyy-MM-dd HH:mm} size {3}" -f $f.FullName, $f.CreationTime, $f.LastWriteTime, $f.Length) 'MS-1211'
            } elseif ($f.Extension -match '^\.as[hpm]x$' -and ($f.CreationTime -ge $Since -or $f.LastWriteTime -ge $Since)) {
                $recent += $f.FullName
            }
            if ($f.Extension -eq '.exe' -and $f.Name -match '(?i)^(srv|gp|godpotato.*|printspoofer.*)\.exe$') {
                Add-Finding 'Files' 'High' "Tool name from ARTEX intrusions in a web folder: $($f.Name)" 'Microsoft: srv.exe wrote sh.aspx; GodPotato and PrintSpoofer were fetched for privilege escalation.' $f.FullName 'MS-1211'
            }
        }
    }
    if ($recent.Count) {
        $sev = 'Medium'; if ($recent.Count -ge 3) { $sev = 'High' }
        Add-Finding 'Files' $sev ("{0} script page(s) created or changed in web folders since {1:yyyy-MM-dd}" -f $recent.Count, $Since) 'Confirm each was a planned deployment. ARTEX leaves short-lived web shells in web and upload folders (Microsoft).' (($recent | Select-Object -First 10) -join '; ') 'MS-1125'
    }
    foreach ($s in (Find-NumberedShells $names)) { Add-Finding 'Files' 'High' 'Incrementing series of script files' 'ARTEX tends to create short-lived web shells with incrementing names (Microsoft).' $s 'MS-1125' }

    # Staging locations: potato tools, srv.exe, eSentire ARTEX panel kit
    $stage = @("$env:WINDIR\Temp", "$env:ProgramData", "$env:PUBLIC", "$env:WINDIR\ServiceProfiles\NetworkService\AppData\Local\Temp", "$env:WINDIR\ServiceProfiles\LocalService\AppData\Local\Temp")
    $kitHashes = @{ '958313A5D79F9746DFC993F86B27F14A5B1AFDE8828C4CE6B1A250317EB2A93E' = 'winsvc.exe FleetAgent RAT (eSentire)'; '64E12790CE9C2034A88F5AB07BBCE5FF7F44A0709E06B908A52DF239B0AB8CDB' = 'malicious WINMM.dll side-loaded by zoom.exe (eSentire)' }
    foreach ($d in $stage) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in (Get-ChildItem -LiteralPath $d -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 100MB })) {
            $hit = $null
            if ($f.Name -match '(?i)^(srv|gp|gp-net4|godpotato.*|printspoofer.*|juicypotato.*|sweetpotato.*|efspotato.*)\.exe$') { $hit = 'Privilege escalation / helper tool name from ARTEX intrusions (Microsoft)' }
            elseif ($f.FullName -match '(?i)\\ProgramData\\winsvc\.exe$') { $hit = 'winsvc.exe in ProgramData (eSentire ARTEX panel kit)' }
            elseif ($f.FullName -match '(?i)\\Temp\\W\d{6,}\\(zoom\.exe|WINMM\.dll)$') { $hit = 'zoom.exe / WINMM.dll side-load folder (eSentire ARTEX panel kit)' }
            elseif ($f.Name -match $script:ShellNameRe) { $hit = 'Web-shell name in a staging folder' }
            if ($hit) {
                $h = ''; try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash } catch { }
                $sev = 'High'; if ($kitHashes.ContainsKey($h)) { $sev = 'Critical'; $hit += ' - SHA-256 matches ' + $kitHashes[$h] }
                Add-Finding 'Files' $sev $hit 'Collect the file for analysis before deleting anything.' ("{0} {1:yyyy-MM-dd HH:mm} sha256={2}" -f $f.FullName, $f.LastWriteTime, $h) 'MS-1211, ESN'
            }
        }
    }
    try {
        $t = Get-ScheduledTask -TaskName 'WinWatchdog' -ErrorAction Stop
        Add-Finding 'Persistence' 'Critical' 'Scheduled task "WinWatchdog" present (eSentire ARTEX panel kit)' 'eSentire: runs C:\ProgramData\winsvc.exe every 5 minutes.' (($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join '; ') 'ESN'
    } catch { }
}

function Invoke-SecretChecks {
    param([hashtable]$State, $Apps)
    $cfgs = @()
    foreach ($a in $Apps) { if ($a.PhysicalPath) { $wc = Join-Path $a.PhysicalPath 'web.config'; if (Test-Path -LiteralPath $wc) { $cfgs += [pscustomobject]@{ App = "$($a.Site)$($a.App)"; Path = $wc } } } }
    foreach ($fw in 'Framework64', 'Framework') {
        foreach ($n in 'web.config', 'machine.config') {
            $p = Join-Path $env:WINDIR "Microsoft.NET\$fw\v4.0.30319\Config\$n"
            if (Test-Path -LiteralPath $p) { $cfgs += [pscustomobject]@{ App = "(.NET $fw $n)"; Path = $p } }
        }
    }
    foreach ($c in $cfgs) {
        $inv = Get-SecretInventory $c.Path
        if ($inv.ExplicitMachineKey -or $inv.ConnectionStrings.Count -or $inv.SecretSettings.Count -or $inv.VaultReferences) {
            $script:Secrets.Add([pscustomobject]@{ App = $c.App; File = $c.Path; ExplicitMachineKey = $inv.ExplicitMachineKey
                ConnectionStrings = ($inv.ConnectionStrings -join ', '); SecretSettings = ($inv.SecretSettings -join ', '); VaultReferences = $inv.VaultReferences })
        }
    }
    # Auto-generated keys of loaded app-pool profiles (value names only; values are never read)
    try {
        foreach ($k in (Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction Stop)) {
            $ak = "Registry::$($k.Name)\Software\Microsoft\ASP.NET\4.0.30319.0"
            if (Test-Path -LiteralPath $ak) {
                $vals = @((Get-Item -LiteralPath $ak).GetValueNames() | Where-Object { $_ -match 'AutoGenKey' })
                if ($vals) { $script:Secrets.Add([pscustomobject]@{ App = "(auto-generated key, SID $($k.PSChildName))"; File = $ak; ExplicitMachineKey = $false; ConnectionStrings = ''; SecretSettings = ($vals -join ', '); VaultReferences = 0 }) }
            }
        }
    } catch { }
    $State.SecretsCount = $script:Secrets.Count
}

function Get-LocalProcessEvents {
    $out = New-Object System.Collections.Generic.List[object]
    $q = @(
        @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1; StartTime = $Since },
        @{ LogName = 'Security'; Id = 4688; StartTime = $Since },
        @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = $Since }
    )
    foreach ($f in $q) {
        try {
            foreach ($e in (Get-WinEvent -FilterHashtable $f -MaxEvents 200000 -ErrorAction Stop)) {
                $x = [xml]$e.ToXml(); $d = @{}
                foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
                if ($f.Id -eq 1) { $out.Add((ConvertTo-ProcessEvent $e.TimeCreated $d['ParentImage'] $d['Image'] $d['CommandLine'] 'Sysmon 1' $d['User'])) }
                elseif ($f.Id -eq 4688) { $out.Add((ConvertTo-ProcessEvent $e.TimeCreated $d['ParentProcessName'] $d['NewProcessName'] $d['CommandLine'] 'Security 4688' $d['SubjectUserName'])) }
                else { $out.Add((ConvertTo-ProcessEvent $e.TimeCreated '' 'powershell.exe' $d['ScriptBlockText'] 'PowerShell 4104' '')) }
            }
        } catch { if ($_.Exception.Message -notmatch 'No events were found') { $script:Notes.Add("Event log $($f.LogName) $($f.Id) not read: $($_.Exception.Message)") } }
    }
    if (-not @($out | Where-Object { $_.Source -eq 'Security 4688' -and $_.CommandLine }).Count -and -not @($out | Where-Object { $_.Source -eq 'Sysmon 1' }).Count) {
        $script:Notes.Add('No process-creation events with command lines were found (no Sysmon, and 4688 command-line auditing is off or rolled over). Export process events from your EDR and re-run with -ProcessEventsCsv.')
    }
    return ,$out
}

function Invoke-LiveChecks {
    param([hashtable]$State)
    # Live children of w3wp.exe
    try {
        $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop)
        $w3 = @($procs | Where-Object { $_.Name -eq 'w3wp.exe' } | ForEach-Object { $_.ProcessId })
        foreach ($p in ($procs | Where-Object { $w3 -contains $_.ParentProcessId })) {
            if ($p.Name -match '^(cmd|powershell|pwsh|cscript|wscript|mshta|certutil|rundll32|regsvr32|whoami|net1?|srv|gp)\.exe$') {
                $hits = @(Test-CommandLine $p.CommandLine)
                $sev = 'High'; if ($hits.Count) { $sev = 'Critical' }
                Add-Finding 'Live' $sev "w3wp.exe has a live child process: $($p.Name)" 'Web worker processes do not normally start shells. Capture memory and the process tree before restarting IIS.' ("PID {0}: {1}" -f $p.ProcessId, $p.CommandLine) 'MS-1211'
            }
        }
    } catch { $script:Notes.Add('Could not list processes.') }
    # Connections to published infrastructure; web worker talking to the Arc identity endpoint
    try {
        foreach ($c in (Get-NetTCPConnection -ErrorAction Stop)) {
            if ($script:IocIps.ContainsKey($c.RemoteAddress)) { Add-Finding 'Live' 'Critical' "Live connection to $($script:IocIps[$c.RemoteAddress])" 'Isolate the server.' ("{0}:{1} -> {2}:{3} PID {4}" -f $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.OwningProcess) 'ESN' }
            if ($c.RemotePort -eq 40342 -and $c.RemoteAddress -in '127.0.0.1', '::1') {
                $pn = ''; try { $pn = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).Name } catch { }
                if ($pn -eq 'w3wp') { Add-Finding 'Live' 'High' 'IIS worker process is connected to the Azure Arc identity endpoint' 'Microsoft saw ARTEX probe the local Arc identity endpoint to obtain cloud tokens.' "PID $($c.OwningProcess) -> 127.0.0.1:40342" 'MS-1211' }
            }
        }
    } catch { }
    try {
        foreach ($d in (Get-DnsClientCache -ErrorAction Stop)) {
            if ($d.Entry -match '(?i)webhook\.site$|\.nip\.io$|\.sslip\.io$') { Add-Finding 'Live' 'Medium' "Relay or wildcard-DNS name in the DNS cache: $($d.Entry)" 'Microsoft: ARTEX uses rotating webhook.site URLs; eSentire: ARTEX kit C2 on a nip.io name.' $d.Entry 'MS-1125, ESN' }
        }
    } catch { }
    # Defender detections
    try {
        $th = @{}; foreach ($t in (Get-MpThreat -ErrorAction Stop)) { $th[[string]$t.ThreatID] = $t.ThreatName }
        foreach ($d in (Get-MpThreatDetection -ErrorAction Stop | Where-Object { $_.InitialDetectionTime -ge $Since })) {
            $name = $th[[string]$d.ThreatID]
            if ($name -match '(?i)ArtexAI|IISNemes|IISMemLeak|IISLeak|IISAuthBypass|SuspSharePointInstance|SharePointLoadShell|GodPotato|PrintSpoofer|Potato|Webshell|ShadowPad') {
                $sev = 'High'; if ($name -match '(?i)ArtexAI') { $sev = 'Critical' }
                Add-Finding 'Defender' $sev "Defender detection: $name" 'A blocked detection still means the attacker reached the server. Investigate.' ("{0:yyyy-MM-dd HH:mm} {1}" -f $d.InitialDetectionTime, (($d.Resources | Select-Object -First 3) -join '; ')) 'MS-1125, MS-1211'
            }
        }
    } catch { $script:Notes.Add('Microsoft Defender detections not read (Defender not present or no permission).') }
    # ARTEX console on this host (unauthorised use or attacker staging): binary, config, default ports 8787/8788
    $cands = @()
    foreach ($r in @("$env:SystemDrive\", "$env:ProgramData", "$env:PUBLIC", "$env:USERPROFILE", "$env:WINDIR\Temp")) {
        if (Test-Path -LiteralPath $r) { $cands += @(Get-ChildItem -LiteralPath $r -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue -Filter 'artex*.exe') }
    }
    foreach ($f in $cands) { Add-Finding 'Tooling' 'High' "ARTEX binary on this host: $($f.Name)" 'An ARTEX console or agent runtime is installed here. Confirm it is an authorised test; otherwise treat the host as an attacker staging point.' $f.FullName 'SRC' }
    try {
        foreach ($l in (Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -in 8787, 8788 })) {
            $pn = ''; try { $pn = (Get-Process -Id $l.OwningProcess -ErrorAction Stop).Path } catch { }
            $sev = 'Low'; if ($pn -match '(?i)artex') { $sev = 'High' }
            Add-Finding 'Tooling' $sev "Listening on port $($l.LocalPort) (ARTEX console default)" 'ARTEX serves its console on 8787 and its proxy on 8788 by default. Other software also uses these ports; check the process.' ("{0}:{1} {2}" -f $l.LocalAddress, $l.LocalPort, $pn) 'SRC'
        }
    } catch { }
}

# --------------------------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------------------------
function Write-Report {
    param([hashtable]$State, [hashtable]$Verdict)
    $line = '=' * 78
    Write-Output $line
    Write-Output " NemesIIS ARTEX hunt  |  host $($State.Host)  |  v$script:ToolVersion  |  $script:AdvisoryId"
    Write-Output $line
    if ($State.HostChecked) {
        Write-Output (" OS                 : {0}" -f $State.Os)
        Write-Output (" NemesIIS .NET fix  : {0}   {1}" -f $State.Patch, ($State.SystemWeb -join '; '))
        Write-Output (" IIS OOB (105519)   : {0}   restart pending: {1}" -f $State.Oob, $State.RebootPending)
        Write-Output (" Exposure window    : {0}   rotate keys/secrets: {1}" -f $State.Exposure, $State.RotateRequired)
        Write-Output (" IIS apps / roots   : {0} / {1}" -f $State.AppCount, @($State.WebRoots).Count)
    }
    if ($State.Process) { Write-Output (" Process events     : {0} analysed, {1} from web workers, max burst {2}/5 min" -f $State.Process.Events, $State.Process.WebWorkerChildren, $State.Process.MaxBurst) }
    if ($State.Logs) { Write-Output (" Web logs           : {0} file(s), {1} request(s), {2} hit(s), {3} burst(s)" -f $State.Logs.Files, $State.Logs.Requests, $State.Logs.Hits, $State.Logs.Bursts) }
    Write-Output (" Hunt window        : since {0:yyyy-MM-dd}" -f $Since)
    Write-Output $line
    Write-Output (" VERDICT [{0}]: {1}" -f $Verdict.Code, $Verdict.Text)
    Write-Output $line
    $order = @{ Critical = 0; High = 1; Medium = 2; Low = 3 }
    foreach ($f in ($script:Findings | Sort-Object @{ e = { $order[$_.Severity] } }, Category)) {
        Write-Output ("[{0}] {1}: {2}" -f $f.Severity.ToUpper(), $f.Category, $f.Title)
        Write-Output ("      {0}" -f $f.Detail)
        if ($f.Evidence) { Write-Output ("      evidence: {0}" -f $f.Evidence) }
        if ($f.Source) { Write-Output ("      source: {0}" -f $f.Source) }
    }
    if ($script:Secrets.Count) {
        Write-Output ''
        Write-Output ' Secrets to rotate if this server was exposed (names only, values are never read out):'
        foreach ($s in $script:Secrets) {
            Write-Output ("  - {0}: machineKey explicit={1}; connectionStrings=[{2}]; secret settings=[{3}]; vault refs={4}" -f $s.App, $s.ExplicitMachineKey, $s.ConnectionStrings, $s.SecretSettings, $s.VaultReferences)
        }
    }
    if ($script:Notes.Count) { Write-Output ''; Write-Output ' Notes:'; foreach ($n in $script:Notes) { Write-Output "  - $n" } }
    Write-Output ''
    Write-Output ' Read-only. No indicator found does not prove a host is clean: ARTEX uses ordinary tools and'
    Write-Output ' its markers change. Also run NemesIIS-Check.ps1 and NemesIIS-LogHunt.ps1 (VTS-SA-2026-1210-NEMESIIS).'
}

function Invoke-Main {
    $onWindows = ($env:OS -eq 'Windows_NT')
    $State = @{
        Host = $(if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { [Environment]::MachineName }); HostChecked = $false; Analysed = $false
        Os = ''; Patch = 'Unknown'; SystemWeb = @(); Oob = 'Unknown'; RebootPending = $false; Exposure = 'Unknown'; RotateRequired = $false
        IisInstalled = $false; AppCount = 0; WebRoots = @(); SecretsCount = 0; Process = $null; Logs = $null
    }
    $isAdmin = $false
    $logs = @(); if ($LogPath) { $logs += $LogPath }
    if ($onWindows -and -not $SkipHost) {
        try { $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { }
        if (-not $isAdmin) { $script:Notes.Add('Not running as Administrator: event logs, other profiles and some folders could not be read. Re-run elevated.') }
        $State.HostChecked = $true
        $ahc = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
        $apps = @(); $script:IisLogDir = "$env:SystemDrive\inetpub\logs\LogFiles"
        if (Test-Path -LiteralPath $ahc) { $State.IisInstalled = $true; $apps = @(Get-IisApps $ahc) } else { $script:Notes.Add('IIS configuration not found: IIS does not appear to be installed.') }
        $State.AppCount = $apps.Count
        Invoke-PatchChecks -State $State
        Invoke-FileChecks -State $State -Apps $apps
        Invoke-SecretChecks -State $State -Apps $apps
        Invoke-LiveChecks -State $State
        $ev = Get-LocalProcessEvents
        if ($ProcessEventsCsv) { foreach ($e in (Import-ProcessEventsCsv $ProcessEventsCsv)) { $ev.Add($e) } }
        $State.Process = Invoke-ProcessAnalysis $ev
        if (-not $NoIisLogs -and $script:IisLogDir -and (Test-Path -LiteralPath $script:IisLogDir)) { $logs += $script:IisLogDir }
    } else {
        if (-not $onWindows -and -not $SkipHost) { $script:Notes.Add('Not Windows: host checks skipped. Only -LogPath and -ProcessEventsCsv inputs were analysed.') }
        if ($ProcessEventsCsv) { $State.Process = Invoke-ProcessAnalysis (Import-ProcessEventsCsv $ProcessEventsCsv); $State.Analysed = $true }
    }
    if ($logs) { $State.Logs = Invoke-LogAnalysis $logs; if ($State.Logs.Files) { $State.Analysed = $true } }

    $v = Get-Verdict -State $State -Findings $script:Findings
    if ($State.HostChecked -and -not $isAdmin -and $v.Code -le 1) { $v = @{ Code = 4; Text = 'UNDETERMINED: not run as Administrator. Re-run elevated before relying on this result' } }

    $result = [ordered]@{
        tool = 'ARTEX-Hunt'; version = $script:ToolVersion; advisory = $script:AdvisoryId; host = $State.Host
        generated = (Get-Date).ToString('o'); since = $Since.ToString('yyyy-MM-dd'); verdict = $v.Text; exit_code = $v.Code
        os = $State.Os; nemesiis_patch = $State.Patch; system_web = $State.SystemWeb; oob_cve_2026_105519 = $State.Oob
        reboot_pending = $State.RebootPending; exposure_window = $State.Exposure; rotate_required = $State.RotateRequired
        process_summary = $State.Process; log_summary = $State.Logs; findings = $script:Findings; secrets_to_rotate = $script:Secrets; notes = $script:Notes
    }
    $base = $null
    if ($OutDir) {
        New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
        $base = Join-Path $OutDir ('{0}_artexhunt_{1}' -f $State.Host, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        $result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath "$base.json" -Encoding UTF8
        $script:Findings | Export-Csv -LiteralPath "$base.csv" -NoTypeInformation -Encoding UTF8
    }
    if ($Json) { $result | ConvertTo-Json -Depth 6 } else { Write-Report -State $State -Verdict $v; if ($base) { Write-Output " Saved: $base.json / .csv" } }
    $script:ExitCode = $v.Code
}

if ($env:ARTEXHUNT_NO_MAIN -ne '1') {
    $script:ExitCode = 4
    try { Invoke-Main } catch { Write-Error "ARTEX-Hunt failed: $($_.Exception.Message)"; $script:ExitCode = 4 }
    exit $script:ExitCode
}
