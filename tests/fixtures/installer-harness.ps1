param([string]$Installer, [string]$InstallDirectory, [string]$ArchivePath, [string]$Scenario)
$ErrorActionPreference = 'Stop'
# CI can inherit PowerShell 7's module search path while this harness runs in
# Windows PowerShell 5.1. Load the matching module, including Get-FileHash.
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Utility\Microsoft.PowerShell.Utility.psd1')
$global:installerTestScenario = $Scenario
$heldLock = $null
$global:installerProbeCount = 0
$global:installerStopped = @()
$global:installerStarted = $false
$global:installerOriginalPort = $env:PORT
function global:Invoke-RestMethod {
    param([string]$Uri, [int]$TimeoutSec)
    $global:installerProbeCount++
    if ($global:installerTestScenario -eq 'startup-reused' -or ($global:installerTestScenario -eq 'startup-ready' -and $global:installerProbeCount -gt 1)) { return @{ msg = 'FlareSolverr is ready!'; version = '3.5.2' } }
    throw 'Offline helper probe.'
}
function global:Start-Process {
    param([string]$FilePath, [string]$WorkingDirectory, [string]$WindowStyle, [string]$RedirectStandardOutput, [string]$RedirectStandardError, [switch]$PassThru)
    $global:installerStarted = $true
    if ($global:installerTestScenario -eq 'startup-spawn-failed') { throw 'Injected process startup failure.' }
    $child = [pscustomobject]@{ Id = 424242; HasExited = ($global:installerTestScenario -eq 'startup-exited') }
    $child | Add-Member -MemberType ScriptMethod -Name Refresh -Value { if ($global:installerTestScenario -eq 'startup-refresh-failed') { throw 'Injected readiness refresh failure.' } }
    return $child
}
function global:taskkill.exe { }
function global:Stop-Process {
    param([int]$Id, [string]$ErrorAction)
    $global:installerStopped += $Id
}

# The real installer performs filesystem transactions. Only archive acquisition
# and extraction are simulated, so failures never contact or start a helper.
if ($Scenario -notin @('corrupt-archive', 'download-corrupt')) {
    function global:Get-FileHash { param([string]$LiteralPath, [string]$Algorithm) return @{ Hash = '309ABD7C821546325AE6C509B40D969C5E39034BE2314D21B3F5E0517FEDA7A7' } }
}
function global:Invoke-WebRequest {
    param([switch]$UseBasicParsing, [string]$Uri, [string]$OutFile, [int]$TimeoutSec)
    Microsoft.PowerShell.Management\Set-Content -LiteralPath $OutFile -Value 'partial download'
    if ($global:installerTestScenario -eq 'download-interrupted') { throw 'Injected interrupted download.' }
    if ($global:installerTestScenario -eq 'download-corrupt') { return }
    throw 'Unexpected network attempt in an offline installer test.'
}
function global:Expand-Archive {
    param([string]$LiteralPath, [string]$DestinationPath, [switch]$Force)
    $runtime = Join-Path $DestinationPath 'flaresolverr'
    New-Item -ItemType Directory -Path $runtime -Force | Out-Null
    if ($global:installerTestScenario -ne 'missing-executable') {
        Microsoft.PowerShell.Management\Set-Content -LiteralPath (Join-Path $runtime 'flaresolverr.exe') -Value 'new runtime'
    }
    if ($global:installerTestScenario -eq 'extraction-failed') { throw 'Injected extraction failure.' }
}
function global:Move-Item {
    param([string]$LiteralPath, [string]$Destination, [switch]$Force)
    if ($global:installerTestScenario -eq 'publish-failed' -and $LiteralPath -match '\\.extract-[^\\]+\\flaresolverr$') { throw 'Injected runtime publish failure.' }
    if ($global:installerTestScenario -eq 'backup-failed' -and $Destination -match '\\.previous-') { throw 'Injected backup move failure.' }
    if ($global:installerTestScenario -eq 'marker-move-failed' -and $LiteralPath -match '\\.installed-') { throw 'Injected marker move failure.' }
    if ($global:installerTestScenario -eq 'marker-replace-partial-failed' -and $LiteralPath -match '\\.installed-') {
        Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
        throw 'Injected marker replacement failure after filesystem change.'
    }
    if ($global:installerTestScenario -eq 'rollback-failed' -and $LiteralPath -match '\\.previous-') { throw 'Injected rollback move failure.' }
    Microsoft.PowerShell.Management\Move-Item -LiteralPath $LiteralPath -Destination $Destination -Force:$Force
}
function global:Set-Content {
    param([Parameter(ValueFromPipeline = $true)]$Value, [string]$LiteralPath, [string]$Encoding)
    process {
        if ($global:installerTestScenario -in @('marker-write-failed', 'rollback-failed') -and $LiteralPath -match '\\.installed-') { throw 'Injected marker write failure.' }
        Microsoft.PowerShell.Management\Set-Content -LiteralPath $LiteralPath -Value $Value -Encoding $Encoding
    }
}
try {
    if ($Scenario -eq 'locked') {
        New-Item -ItemType Directory -Path $InstallDirectory -Force | Out-Null
        $heldLock = [IO.File]::Open((Join-Path $InstallDirectory 'install.lock'), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    }
    $parameters = @{ PrepareOnly = $true; InstallDirectory = $InstallDirectory; LockTimeoutMs = 20 }
    if ($Scenario.StartsWith('startup-')) {
        $parameters.PrepareOnly = $false
        $parameters.StartupTimeoutSeconds = 1
        $parameters.OwnershipFile = Join-Path $InstallDirectory 'owned.json'
        $parameters.OwnershipNonce = 'test-nonce'
        if ($Scenario -eq 'startup-ownership-failed') { $parameters.OwnershipFile = Join-Path $InstallDirectory 'missing\owned.json' }
    }
    if ($Scenario -notin @('download-interrupted', 'download-corrupt')) { $parameters.ArchivePath = $ArchivePath }
    $result = & $Installer @parameters
    @{ ok = $true; result = ($result | ConvertFrom-Json); started = $global:installerStarted; stopped = @($global:installerStopped); portRestored = ($env:PORT -eq $global:installerOriginalPort) } | ConvertTo-Json -Depth 5 -Compress
} catch {
    @{ ok = $false; message = $_.Exception.Message; started = $global:installerStarted; stopped = @($global:installerStopped); portRestored = ($env:PORT -eq $global:installerOriginalPort) } | ConvertTo-Json -Compress
} finally {
    if ($heldLock) { $heldLock.Dispose() }
}
