<#
.SYNOPSIS
    Is My PC Hacked? - read-only Windows security check-up
    by OSINTGH0ST

.DESCRIPTION
    Runs 5 checks and gives a verdict:
      1. Network connections  - who is your PC talking to, and is the program signed?
      2. Startup persistence  - what auto-runs at boot/logon (Run keys, Startup folder, Scheduled Tasks)
      3. Process tree         - Office spawning shells, fake system processes, encoded PowerShell
      4. Logon activity       - failed logons, remote logons, new accounts, RDP, local admins
      5. Windows Defender     - real-time protection, tamper protection, exclusions, detections

    This script is READ-ONLY. It changes nothing on your system.
    Run as Administrator for full results (Security log, all command lines, Defender exclusions).

.EXAMPLE
    .\Is-MyPCHacked.ps1
    .\Is-MyPCHacked.ps1 -Report          # also saves a text report to your Desktop
    .\Is-MyPCHacked.ps1 -Hours 72        # look back 72 hours in the logs
#>
[CmdletBinding()]
param(
    [switch]$Report,
    [int]$Hours = 24
)

$ErrorActionPreference = 'SilentlyContinue'
$Findings = New-Object System.Collections.Generic.List[object]
$SigCache = @{}

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)

# Shared "sketchy" patterns
$BadPathRx = '\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\Users\\Public\\|\\Downloads\\|\\\$Recycle\.Bin\\'
$BadCmdRx  = '-enc(odedcommand)?\s|-e\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hid|FromBase64String|DownloadString|DownloadFile|IEX\s*\(|Invoke-Expression|mshta(\.exe)?\s+["'']?(http|javascript|vbscript)|regsvr32.+/i:http|certutil.+-urlcache'
$OfficeRx  = '^(winword|excel|powerpnt|outlook|onenote|msaccess|mspub|acrord32|acrobat)\.exe$'
$ShellRx   = '^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin)\.exe$'
$WinDirRx  = '^' + [regex]::Escape($env:windir) + '\\((System32|SysWOW64)\\)?[^\\]+$'

# ---------- helpers ----------
function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host ("=" * 70) -ForegroundColor DarkCyan
    Write-Host "  $Title" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor DarkCyan
}

function Add-Finding([string]$Check, [string]$Severity, [string]$Detail) {
    $Findings.Add([pscustomobject]@{ Check = $Check; Severity = $Severity; Detail = $Detail })
    $color = switch ($Severity) { 'HIGH' { 'Red' } 'MEDIUM' { 'Yellow' } default { 'DarkYellow' } }
    Write-Host "  [!] [$Severity] $Detail" -ForegroundColor $color
}

function Write-Ok([string]$Text) { Write-Host "  [+] $Text" -ForegroundColor Green }
function Write-Info([string]$Text) { Write-Host "  [i] $Text" -ForegroundColor DarkGray }

function Get-SigStatus([string]$Path) {
    if (-not $Path) { return 'Unknown' }
    if (-not $SigCache.ContainsKey($Path)) {
        $s = Get-AuthenticodeSignature -FilePath $Path
        $SigCache[$Path] = if ($s) { [string]$s.Status } else { 'Unknown' }
    }
    return $SigCache[$Path]
}

# ---------- start ----------
if ($Report) {
    $ReportPath = Join-Path ([Environment]::GetFolderPath('Desktop')) ("PC-CheckUp_{0:yyyy-MM-dd_HHmm}.txt" -f (Get-Date))
    Start-Transcript -Path $ReportPath | Out-Null
}

Clear-Host
Write-Host @"

   ___      __  __        ___  ___   _  _         _          _ ___
  |_ _|___ |  \/  |_  _  | _ \/ __| | || |__ _ __| |_____ __| |__ \
   | |(_-< | |\/| | || | |  _/ (__  | __ / _`` / _| / / -_) _`` | /_/
  |___/__/ |_|  |_|\_, | |_|  \___| |_||_\__,_\__|_\_\___\__,_|(_)
                   |__/                                by OSINTGH0ST
"@ -ForegroundColor Green

Write-Host ("  Computer : {0}   User: {1}   Time: {2}" -f $env:COMPUTERNAME, $env:USERNAME, (Get-Date))
if ($IsAdmin) { Write-Ok "Running as Administrator - full scan." }
else { Write-Host "  [!] Not running as Administrator - some checks will be limited." -ForegroundColor Yellow }
Write-Info "Read-only scan. Nothing on this PC will be changed."

# =====================================================================
# 1. NETWORK CONNECTIONS
# =====================================================================
Write-Section "1/5  NETWORK - who is your PC talking to right now?"

$procs = @{}
Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_ }

$conns = Get-NetTCPConnection -State Established |
    Where-Object { $_.RemoteAddress -notmatch '^(127\.|::1$|0\.0\.0\.0$|::$)' }

$netRows = foreach ($c in $conns) {
    $p = $procs[[int]$c.OwningProcess]
    [pscustomobject]@{
        Process   = if ($p) { $p.ProcessName } else { '?' }
        PID       = $c.OwningProcess
        Remote    = "$($c.RemoteAddress):$($c.RemotePort)"
        LocalPort = $c.LocalPort
        Signed    = Get-SigStatus $p.Path
        Path      = $p.Path
    }
}

if ($netRows) {
    $netRows | Sort-Object Process | Format-Table Process, PID, Remote, LocalPort, Signed -AutoSize | Out-Host
    $netRows | Where-Object Path | Group-Object Path | ForEach-Object {
        $r = $_.Group[0]
        if ($r.Signed -ne 'Valid') {
            Add-Finding 'Network' 'HIGH' "Unsigned program online: $($r.Process) ($($_.Count) conn) -> $($r.Path)"
        }
        if ($r.Path -match $BadPathRx) {
            Add-Finding 'Network' 'HIGH' "Program in a sketchy folder is online: $($r.Path)"
        }
    }
} else {
    Write-Info "No established outside connections."
}

# Listening ports open to the network (not just localhost)
$listen = Get-NetTCPConnection -State Listen |
    Where-Object { $_.LocalAddress -in '0.0.0.0', '::' } |
    Sort-Object LocalPort -Unique
Write-Info ("Ports listening on all interfaces: " + (($listen.LocalPort | Sort-Object) -join ', '))
foreach ($l in $listen) {
    $p = $procs[[int]$l.OwningProcess]
    if ($p.Path -and (Get-SigStatus $p.Path) -ne 'Valid') {
        Add-Finding 'Network' 'MEDIUM' "Unsigned program listening on port $($l.LocalPort): $($p.ProcessName) -> $($p.Path)"
    }
}

# =====================================================================
# 2. STARTUP PERSISTENCE
# =====================================================================
Write-Section "2/5  PERSISTENCE - what runs automatically?"

$startup = Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location, User
if ($startup) {
    Write-Host "  Startup programs (Run keys + Startup folders):" -ForegroundColor White
    $startup | Format-Table Name, User, Command -AutoSize -Wrap | Out-Host
    foreach ($s in $startup) {
        if ($s.Command -match $BadPathRx) { Add-Finding 'Startup' 'HIGH' "Auto-runs from a sketchy folder: $($s.Name) -> $($s.Command)" }
        if ($s.Command -match $BadCmdRx)  { Add-Finding 'Startup' 'HIGH' "Auto-runs a suspicious command: $($s.Name) -> $($s.Command)" }
        if ($s.Command -match '\b(wscript|cscript|mshta)(\.exe)?\b') { Add-Finding 'Startup' 'MEDIUM' "Script host at startup: $($s.Name) -> $($s.Command)" }
    }
}

$tasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' }
$taskRows = foreach ($t in $tasks) {
    [pscustomobject]@{
        Task  = $t.TaskName
        State = $t.State
        Runs  = (($t.Actions | ForEach-Object { ("$($_.Execute) $($_.Arguments)").Trim() }) -join ' | ')
    }
}
if ($taskRows) {
    Write-Host "  Non-Microsoft scheduled tasks:" -ForegroundColor White
    $taskRows | Format-Table Task, State, Runs -AutoSize -Wrap | Out-Host
    foreach ($t in $taskRows) {
        if ($t.Runs -match $BadPathRx) { Add-Finding 'Tasks' 'HIGH' "Task runs from a sketchy folder: $($t.Task) -> $($t.Runs)" }
        if ($t.Runs -match $BadCmdRx)  { Add-Finding 'Tasks' 'HIGH' "Task runs a suspicious command: $($t.Task) -> $($t.Runs)" }
    }
} else {
    Write-Info "No non-Microsoft scheduled tasks."
}

# =====================================================================
# 3. PROCESS TREE
# =====================================================================
Write-Section "3/5  PROCESSES - anything launched by something it shouldn't be?"

$all = Get-CimInstance Win32_Process
$byId = @{}
foreach ($p in $all) { $byId[[int]$p.ProcessId] = $p }

$SysNames = 'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'explorer.exe', 'wininit.exe'

$shellRows = foreach ($p in $all) {
    $parent = $byId[[int]$p.ParentProcessId]
    $parentName = if ($parent) { $parent.Name } else { '<exited>' }

    # Office/PDF reader spawning a shell = classic malicious-document behavior
    if ($parent -and $parent.Name -match $OfficeRx -and $p.Name -match $ShellRx) {
        Add-Finding 'Process' 'HIGH' "$($parent.Name) launched $($p.Name) (PID $($p.ProcessId))"
    }
    # System process name running from the wrong folder = impersonation
    if ($p.Name -in $SysNames -and $p.ExecutablePath -and $p.ExecutablePath -notmatch $WinDirRx) {
        Add-Finding 'Process' 'HIGH' "Fake system process? $($p.Name) running from $($p.ExecutablePath)"
    }
    if ($p.ExecutablePath -match $BadPathRx) {
        Add-Finding 'Process' 'MEDIUM' "$($p.Name) (PID $($p.ProcessId)) running from $($p.ExecutablePath)"
    }
    if ($p.CommandLine -match $BadCmdRx) {
        Add-Finding 'Process' 'HIGH' "Suspicious command line - $($p.Name) PID $($p.ProcessId): $($p.CommandLine)"
    }

    if ($p.Name -match $ShellRx) {
        [pscustomobject]@{ Shell = $p.Name; PID = $p.ProcessId; Parent = $parentName; PPID = $p.ParentProcessId }
    }
}

$lsassCount = @($all | Where-Object Name -eq 'lsass.exe').Count
if ($lsassCount -gt 1) { Add-Finding 'Process' 'HIGH' "There are $lsassCount copies of lsass.exe - there should only be 1" }

Write-Info "$(@($all).Count) processes running."
if ($shellRows) {
    Write-Host "  Shells / script hosts running right now and who launched them:" -ForegroundColor White
    $shellRows | Format-Table -AutoSize | Out-Host
}
if (-not $IsAdmin) { Write-Info "Run as admin to see command lines of every process." }

# =====================================================================
# 4. LOGON ACTIVITY
# =====================================================================
Write-Section "4/5  LOGONS - who has been getting in? (last $Hours hours)"

$LogonTypes = @{ 2 = 'Interactive'; 3 = 'Network'; 4 = 'Batch'; 5 = 'Service'; 7 = 'Unlock'; 8 = 'NetworkCleartext'; 9 = 'NewCredentials'; 10 = 'RDP'; 11 = 'Cached' }

# RDP status (registry read only)
$rdp = (Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
if ($rdp -eq 0) { Add-Finding 'Logon' 'MEDIUM' "Remote Desktop is ENABLED. Turn it off if you don't use it." }
else { Write-Ok "Remote Desktop is disabled." }

# Local admins
$admins = Get-LocalGroupMember -Group 'Administrators'
if ($admins) { Write-Info ("Local admins: " + (($admins.Name) -join ', ')) }

if (-not $IsAdmin) {
    Write-Host "  [-] Security log skipped - needs Administrator." -ForegroundColor DarkGray
} else {
    $since = (Get-Date).AddHours(-$Hours)

    # Failed logons (4625)
    $failed = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625; StartTime = $since })
    if ($failed.Count -gt 0) {
        $failRows = foreach ($e in $failed) {
            [pscustomobject]@{
                Time = $e.TimeCreated
                User = $e.Properties[5].Value
                Type = $LogonTypes[[int]$e.Properties[10].Value]
                IP   = $e.Properties[19].Value
            }
        }
        Write-Host "  Failed logons: $($failed.Count)" -ForegroundColor White
        $failRows | Group-Object User, IP | Sort-Object Count -Descending |
            Select-Object Count, @{ n = 'User, IP'; e = { $_.Name } } | Format-Table -AutoSize | Out-Host
        $sev = if ($failed.Count -ge 10) { 'HIGH' } else { 'LOW' }
        Add-Finding 'Logon' $sev "$($failed.Count) failed logon(s) in the last $Hours h"
    } else {
        Write-Ok "No failed logons."
    }

    # Successful remote logons (4624 type 3/10 from a real IP)
    $ok = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since })
    $remote = foreach ($e in $ok) {
        $type = [int]$e.Properties[8].Value
        $user = [string]$e.Properties[5].Value
        $ip   = [string]$e.Properties[18].Value
        if ($type -in 3, 10 -and $ip -notin '-', '', '127.0.0.1', '::1' -and $user -notmatch '\$$|^ANONYMOUS LOGON$') {
            [pscustomobject]@{ Time = $e.TimeCreated; User = $user; Type = $LogonTypes[$type]; IP = $ip }
        }
    }
    if ($remote) {
        Write-Host "  Successful logons from another machine:" -ForegroundColor White
        $remote | Sort-Object Time -Descending | Select-Object -First 15 | Format-Table -AutoSize | Out-Host
        $remote | Where-Object Type -eq 'RDP' | Group-Object IP | ForEach-Object {
            Add-Finding 'Logon' 'HIGH' "RDP logon from $($_.Name) ($($_.Count)x) - was this you?"
        }
    } else {
        Write-Ok "No remote logons."
    }

    # New user accounts (4720) - attackers love making a backdoor account
    $newUsers = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4720; StartTime = $since })
    foreach ($e in $newUsers) {
        Add-Finding 'Logon' 'HIGH' "New user account created: $($e.Properties[0].Value) at $($e.TimeCreated)"
    }
}

# =====================================================================
# 5. WINDOWS DEFENDER
# =====================================================================
Write-Section "5/5  DEFENDER - is your antivirus actually protecting you?"

$mp = Get-MpComputerStatus
if (-not $mp) {
    Write-Info "Couldn't read Defender status (a third-party antivirus may be installed)."
} else {
    [pscustomobject]@{
        'Antivirus on'         = $mp.AntivirusEnabled
        'Real-time protection' = $mp.RealTimeProtectionEnabled
        'Tamper protection'    = $mp.IsTamperProtected
        'Signature age'        = "$($mp.AntivirusSignatureAge) day(s)"
        'Last quick scan'      = $mp.QuickScanEndTime
        'Last full scan'       = $mp.FullScanEndTime
    } | Format-List | Out-Host

    if (-not $mp.AntivirusEnabled)           { Add-Finding 'Defender' 'HIGH'   "Antivirus is OFF" }
    if (-not $mp.RealTimeProtectionEnabled)  { Add-Finding 'Defender' 'HIGH'   "Real-time protection is OFF" }
    if ($mp.IsTamperProtected -eq $false)    { Add-Finding 'Defender' 'MEDIUM' "Tamper protection is OFF" }
    if ($mp.AntivirusSignatureAge -gt 3)     { Add-Finding 'Defender' 'MEDIUM' "Virus definitions are $($mp.AntivirusSignatureAge) days old" }

    # Exclusions - malware likes to add itself here
    if ($IsAdmin) {
        $pref = Get-MpPreference
        $excl = @($pref.ExclusionPath) + @($pref.ExclusionProcess) + @($pref.ExclusionExtension) |
            Where-Object { $_ -and $_ -notlike 'N/A*' }
        if ($excl) {
            foreach ($x in $excl) { Add-Finding 'Defender' 'MEDIUM' "Defender exclusion: $x - did you add this?" }
        } else {
            Write-Ok "No Defender exclusions."
        }
    }

    # Detections in the last 30 days
    $names = @{}
    Get-MpThreat | ForEach-Object { $names[[string]$_.ThreatID] = $_.ThreatName }
    $det = Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddDays(-30) }
    if ($det) {
        Write-Host "  Threats detected in the last 30 days:" -ForegroundColor White
        $det | Sort-Object InitialDetectionTime -Descending | Select-Object `
            @{ n = 'When';    e = { $_.InitialDetectionTime } },
            @{ n = 'Threat';  e = { $names[[string]$_.ThreatID] } },
            @{ n = 'Cleaned'; e = { $_.ActionSuccess } },
            @{ n = 'File';    e = { ($_.Resources -join '; ') } } | Format-Table -AutoSize -Wrap | Out-Host
        foreach ($d in $det) {
            $sev = if ($d.ActionSuccess) { 'LOW' } else { 'HIGH' }
            Add-Finding 'Defender' $sev "Detection: $($names[[string]$d.ThreatID]) (cleaned: $($d.ActionSuccess))"
        }
    } else {
        Write-Ok "No threats detected in the last 30 days."
    }
}

# =====================================================================
# VERDICT
# =====================================================================
Write-Section "VERDICT"

$high = @($Findings | Where-Object Severity -eq 'HIGH').Count
$med  = @($Findings | Where-Object Severity -eq 'MEDIUM').Count
$low  = @($Findings | Where-Object Severity -eq 'LOW').Count

if ($Findings.Count -eq 0) {
    Write-Host "  CLEAN - no red flags found." -ForegroundColor Green
} else {
    Write-Host ("  HIGH: {0}   MEDIUM: {1}   LOW: {2}" -f $high, $med, $low) -ForegroundColor White
    $Findings | Sort-Object @{ e = { switch ($_.Severity) { 'HIGH' { 0 } 'MEDIUM' { 1 } default { 2 } } } } |
        Format-Table Severity, Check, Detail -AutoSize -Wrap | Out-Host

    if ($high -gt 0) {
        Write-Host "  Some things need a closer look. Google each one before you panic -" -ForegroundColor Red
        Write-Host "  a flag means 'investigate', not 'you're definitely hacked'." -ForegroundColor Red
    } else {
        Write-Host "  Nothing serious. Review the items above to be sure." -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Info "Next step: Start-MpScan -ScanType QuickScan   (runs a Defender scan)"

if ($Report) {
    Stop-Transcript | Out-Null
    Write-Ok "Report saved to $ReportPath"
}
Write-Host ""
