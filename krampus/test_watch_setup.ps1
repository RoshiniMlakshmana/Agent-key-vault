<#
test_watch_setup.ps1 - unit test for watch_setup.ps1's baseline save/restore.

Dot-sources watch_setup.ps1 (its main body does NOT run on dot-source), then
overrides the auditpol / registry accessors with in-memory mocks so the test
needs no admin and touches nothing real. Proves the fix: running setup TWICE
and then -Undo restores the ORIGINAL (pre-setup) state, not the enabled state.

Run:  powershell -ExecutionPolicy Bypass -File krampus\test_watch_setup.ps1
#>
$ErrorActionPreference = "Stop"
$failures = 0
function Assert-Eq($expected, $actual, $msg) {
    if ($expected -eq $actual) {
        Write-Host ("  ok: {0}" -f $msg)
    } else {
        Write-Host ("  FAIL: {0}  (expected '{1}', got '{2}')" -f $msg, $expected, $actual)
        $script:failures++
    }
}
function Assert-True($cond, $msg) { Assert-Eq $true ([bool]$cond) $msg }

# Pull in the functions under test (guarded main will not run on dot-source).
. "$PSScriptRoot\watch_setup.ps1"

# ---- In-memory mocks for the state accessors (override after dot-source) ----
$script:MockState = @{ FileSystem = "No Auditing"; ProcessCreation = "No Auditing"; CmdLine = "ABSENT" }

function Get-AuditSetting([string]$Sub) {
    switch ($Sub) {
        "File System"      { return $script:MockState.FileSystem }
        "Process Creation" { return $script:MockState.ProcessCreation }
        default            { return "No Auditing" }
    }
}
function Set-AuditSuccess([string]$Sub, [bool]$Enable) {
    $val = if ($Enable) { "Success" } else { "No Auditing" }
    switch ($Sub) {
        "File System"      { $script:MockState.FileSystem = $val }
        "Process Creation" { $script:MockState.ProcessCreation = $val }
    }
}
function Get-CmdlineLogging { return $script:MockState.CmdLine }
function Set-CmdlineLogging([string]$Value) { $script:MockState.CmdLine = $Value }

# ---- Scenario: ORIGINAL = everything off; setup twice; then undo -----------
$backup = Join-Path $env:TEMP ("watchtest_{0}.txt" -f ([guid]::NewGuid()))
if (Test-Path $backup) { Remove-Item $backup -Force }

try {
    # First setup: capture baseline, then enable.
    Save-WatchBaseline $backup
    Set-AuditSuccess "File System" $true
    Set-AuditSuccess "Process Creation" $true
    Set-CmdlineLogging "1"

    # Baseline file must hold the ORIGINAL (off) state.
    $saved = Get-Content $backup -Raw
    Assert-True ($saved -match "FileSystem=No Auditing")      "baseline recorded File System = off"
    Assert-True ($saved -match "ProcessCreation=No Auditing") "baseline recorded Process Creation = off"
    Assert-True ($saved -match "CmdLine=ABSENT")              "baseline recorded CmdLine = absent"

    # Second setup (the bug trigger): must NOT overwrite the baseline.
    Save-WatchBaseline $backup
    Set-AuditSuccess "File System" $true
    Set-AuditSuccess "Process Creation" $true
    Set-CmdlineLogging "1"

    $saved2 = Get-Content $backup -Raw
    Assert-Eq $saved $saved2 "second setup did not overwrite the saved baseline"

    # Sanity: state is currently enabled before undo.
    Assert-Eq "Success" $script:MockState.FileSystem      "File System enabled before undo"
    Assert-Eq "1"       $script:MockState.CmdLine         "CmdLine enabled before undo"

    # Undo: must restore ORIGINAL (off) state and delete the backup.
    Restore-WatchBaseline $backup
    Assert-Eq "No Auditing" $script:MockState.FileSystem      "undo restored File System = off"
    Assert-Eq "No Auditing" $script:MockState.ProcessCreation "undo restored Process Creation = off"
    Assert-Eq "ABSENT"      $script:MockState.CmdLine         "undo restored CmdLine = absent"
    Assert-True (-not (Test-Path $backup))                    "backup deleted after undo"
}
finally {
    if (Test-Path $backup) { Remove-Item $backup -Force }
}

if ($failures -eq 0) {
    Write-Host "`nwatch_setup baseline test: PASS"
    exit 0
} else {
    Write-Host ("`nwatch_setup baseline test: {0} FAILURE(S)" -f $failures)
    exit 1
}
