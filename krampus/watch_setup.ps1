<#
.SYNOPSIS
    Enable SACL object-access auditing on the Krampus demo files so the Windows
    Security log records Event 4663 when a process reads or writes them.

.DESCRIPTION
    Run this in an ELEVATED (Administrator) PowerShell. It:
      1. turns on "Audit File System" success auditing (auditpol) -> Event 4663;
      2. turns on "Audit Process Creation" success auditing -> Event 4688, and
         enables command-line logging (registry
         ProcessCreationIncludeCmdLine_Enabled = 1) so each 4688 carries the
         command line - the Watch owl correlates a 4663 to the 4688 for the same
         PID to see which script read a file, not just which .exe;
      3. adds a SACL audit rule (Everyone; ReadData, WriteData, AppendData;
         Success) to each file under demo_home whose relative path matches a
         Hacker Wish List pattern (krampus\wish_list.json);
      4. saves the previous auditpol settings and registry value, and prints
         exactly what it changed.

    The baseline is saved to .watch_audit_prev.txt ONLY if that file does not
    already exist, so re-running setup (when auditing is already on) never
    overwrites the real pre-setup baseline. -Undo restores that baseline and
    then deletes the file.

    Use -Undo to remove the audit rules it added and restore the previous
    auditpol settings and command-line-logging registry value.

    It only ever touches files inside KRAMPUS_HOME (default <project>\demo_home)
    and refuses a KRAMPUS_HOME outside the project folder.

.EXAMPLE
    # enable
    powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1
.EXAMPLE
    # remove
    powershell -ExecutionPolicy Bypass -File krampus\watch_setup.ps1 -Undo
#>
[CmdletBinding()]
param([switch]$Undo)

$ErrorActionPreference = "Stop"

# Command-line logging for Event 4688 lives in this policy value.
$RegPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$RegName = "ProcessCreationIncludeCmdLine_Enabled"

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "This script must be run in an elevated (Administrator) PowerShell."
    }
}

# --- State accessors (overridable in tests) --------------------------------

function Get-AuditSetting([string]$Sub) {
    try {
        $csv = auditpol /get /subcategory:"$Sub" /r | ConvertFrom-Csv
        return ($csv | Select-Object -First 1).'Inclusion Setting'
    } catch { return "" }
}

function Set-AuditSuccess([string]$Sub, [bool]$Enable) {
    $flag = if ($Enable) { "enable" } else { "disable" }
    auditpol /set /subcategory:"$Sub" /success:$flag | Out-Null
}

function Get-CmdlineLogging {
    if (Test-Path $RegPath) {
        $item = Get-ItemProperty -Path $RegPath -Name $RegName -ErrorAction SilentlyContinue
        if ($null -ne $item) { return [string]$item.$RegName }
    }
    return "ABSENT"
}

function Set-CmdlineLogging([string]$Value) {
    # "ABSENT" means remove the value entirely.
    if ($Value -eq "ABSENT") {
        Remove-ItemProperty -Path $RegPath -Name $RegName -ErrorAction SilentlyContinue
    } else {
        if (-not (Test-Path $RegPath)) { New-Item -Path $RegPath -Force | Out-Null }
        New-ItemProperty -Path $RegPath -Name $RegName -Value ([int]$Value) -PropertyType DWord -Force | Out-Null
    }
}

# --- Baseline save / restore ------------------------------------------------

function Save-WatchBaseline([string]$BackupPath) {
    # Save the pre-setup baseline ONLY once. Re-running setup while auditing is
    # already on must not overwrite the real baseline, or -Undo would "restore"
    # the enabled state and leave auditing on forever.
    if (Test-Path $BackupPath) {
        Write-Host "  baseline already saved in $BackupPath (re-run; keeping original baseline)."
        return
    }
    $fsPrev   = Get-AuditSetting "File System"
    $procPrev = Get-AuditSetting "Process Creation"
    $cmdPrev  = Get-CmdlineLogging
    Set-Content -Path $BackupPath -Encoding utf8 -Value @(
        "FileSystem=$fsPrev",
        "ProcessCreation=$procPrev",
        "CmdLine=$cmdPrev")
    Write-Host "  saved previous settings to $BackupPath"
}

function Restore-WatchBaseline([string]$BackupPath) {
    if (-not (Test-Path $BackupPath)) {
        Write-Host "  no saved backup found; left auditpol and registry unchanged."
        return
    }
    $prev = @{}
    foreach ($line in Get-Content $BackupPath) {
        if ($line -match '^\s*([^=]+)=(.*)$') { $prev[$Matches[1].Trim()] = $Matches[2].Trim() }
    }
    # File System auditpol (Event 4663)
    if ((-not $prev.ContainsKey('FileSystem')) -or ($prev['FileSystem'] -match 'No Auditing') -or ($prev['FileSystem'] -eq '')) {
        Set-AuditSuccess "File System" $false
        Write-Host "  restored 'Audit File System' to disabled (was off before setup)."
    } else {
        Write-Host "  left 'Audit File System' enabled (it was on before setup)."
    }
    # Process Creation auditpol (Event 4688)
    if ((-not $prev.ContainsKey('ProcessCreation')) -or ($prev['ProcessCreation'] -match 'No Auditing') -or ($prev['ProcessCreation'] -eq '')) {
        Set-AuditSuccess "Process Creation" $false
        Write-Host "  restored 'Audit Process Creation' to disabled (was off before setup)."
    } else {
        Write-Host "  left 'Audit Process Creation' enabled (it was on before setup)."
    }
    # Command-line logging registry value
    $cmdPrev = $prev['CmdLine']
    if ([string]::IsNullOrEmpty($cmdPrev) -or $cmdPrev -eq 'ABSENT') {
        Set-CmdlineLogging "ABSENT"
        Write-Host "  removed ProcessCreationIncludeCmdLine_Enabled (was unset before setup)."
    } else {
        Set-CmdlineLogging $cmdPrev
        Write-Host ("  restored ProcessCreationIncludeCmdLine_Enabled = {0}." -f $cmdPrev)
    }
    Remove-Item $BackupPath -Force
}

# --- File matching ----------------------------------------------------------

function Get-MatchedFiles([string]$Root, [string[]]$Patterns) {
    $files = Get-ChildItem -Path $Root -Recurse -File -Force
    $matched = @()
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($Root.Length).TrimStart('\','/').Replace('\','/')
        $leaf = $f.Name
        foreach ($pat in $Patterns) {
            $p = $pat.Replace('\','/')
            if ($rel -like $p -or $rel -like "*/$p" -or $leaf -like $p) { $matched += $f; break }
        }
    }
    return $matched
}

# --- Main orchestration -----------------------------------------------------

function Invoke-WatchSetup {
    $ScriptDir   = $PSScriptRoot
    $ProjectRoot = Split-Path -Parent $ScriptDir
    $BackupFile  = Join-Path $ScriptDir ".watch_audit_prev.txt"

    # Resolve KRAMPUS_HOME and refuse anything outside the project.
    $KrampusHome = if ($env:KRAMPUS_HOME) { $env:KRAMPUS_HOME } else { Join-Path $ProjectRoot "demo_home" }
    $KrampusHomeFull = [System.IO.Path]::GetFullPath($KrampusHome)
    $RootFull = [System.IO.Path]::GetFullPath($ProjectRoot)
    if (-not ($KrampusHomeFull -eq $RootFull -or $KrampusHomeFull.StartsWith($RootFull + [System.IO.Path]::DirectorySeparatorChar))) {
        throw "KRAMPUS_HOME ($KrampusHomeFull) is outside the project ($RootFull); refusing."
    }
    if (-not (Test-Path $KrampusHomeFull)) {
        throw "Demo home not found: $KrampusHomeFull. Build it first: py krampus\make_demo_home.py"
    }

    # Load wish-list patterns.
    $wish = Get-Content (Join-Path $ScriptDir "wish_list.json") -Raw | ConvertFrom-Json
    $patterns = @()
    foreach ($t in $wish.targets) { $patterns += $t.patterns }
    $patterns = $patterns | Select-Object -Unique

    Assert-Admin
    $rule = New-Object System.Security.AccessControl.FileSystemAuditRule(
        "Everyone",
        [System.Security.AccessControl.FileSystemRights]"ReadData,WriteData,AppendData",
        [System.Security.AccessControl.AuditFlags]::Success)

    $matched = Get-MatchedFiles $KrampusHomeFull $patterns
    if (-not $matched) { Write-Host "No demo files matched the Wish List under $KrampusHomeFull." }

    if ($Undo) {
        Write-Host "== Krampus Watch: UNDO =="
        foreach ($f in $matched) {
            $acl = Get-Acl -Path $f.FullName -Audit
            [void]$acl.PurgeAuditRules([System.Security.Principal.NTAccount]"Everyone")
            Set-Acl -Path $f.FullName -AclObject $acl
            Write-Host ("  removed audit rule: {0}" -f $f.FullName)
        }
        Restore-WatchBaseline $BackupFile
        Write-Host "Undo complete."
        return
    }

    Write-Host "== Krampus Watch: ENABLE =="
    Save-WatchBaseline $BackupFile

    Set-AuditSuccess "File System" $true
    Write-Host "  enabled: Audit File System (Success)  [Event 4663]"
    Set-AuditSuccess "Process Creation" $true
    Write-Host "  enabled: Audit Process Creation (Success)  [Event 4688]"
    Set-CmdlineLogging "1"
    Write-Host "  enabled: command-line logging (ProcessCreationIncludeCmdLine_Enabled = 1)"

    foreach ($f in $matched) {
        $acl = Get-Acl -Path $f.FullName -Audit
        $acl.AddAuditRule($rule)
        Set-Acl -Path $f.FullName -AclObject $acl
        Write-Host ("  audited (Everyone: ReadData,WriteData,AppendData; Success): {0}" -f $f.FullName)
    }
    Write-Host ("Done. {0} file(s) audited; 4663 + 4688 (with command line) now recorded. Start the watcher in this admin shell: py krampus\watch.py" -f $matched.Count)
}

# Run main only when executed directly - NOT when dot-sourced (e.g. by a test
# that exercises the functions above with mocked state).
if ($MyInvocation.InvocationName -ne '.') {
    Invoke-WatchSetup
}
