<#
.SYNOPSIS
  Windows launcher for TzMice_pest v2.

.EXAMPLE
  .\Scan-TzMice.ps1 bait
  .\Scan-TzMice.ps1 trap -Platform android -Bugreport .\bugreport.zip -OutputJson .\br.json
  .\Scan-TzMice.ps1 ir -OutDir .\ir-android-out
  .\Scan-TzMice.ps1 trap -Platform mdm -InputCsv .\devices.csv
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('bait', 'trap', 'sweep', 'ir', 'export', 'update-iocs', 'report')]
    [string]$Command = 'sweep',

    [ValidateSet('android', 'windows', 'linux', 'ios', 'apple', 'mdm', 'sigma')]
    [string]$Platform = 'windows',

    [string[]]$ApkRoot = @(),
    [string[]]$ExportRoot = @(),
    [string[]]$Root = @(),
    [string[]]$ProfileRoot = @(),
    [string]$Bugreport = '',
    [string]$InputCsv = '',
    [string]$Serial = '',
    [string]$OutDir = 'ir-android-out',
    [switch]$OfflineOnly,
    [switch]$SkipDns,
    [switch]$SkipAndroid,
    [switch]$SkipIos,
    [switch]$UseYara,
    [string]$OutputJson = '',
    [string]$OutputSarif = '',
    [switch]$DryRun,
    [switch]$NoBanner
)

$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Here

$py = Get-Command python -ErrorAction SilentlyContinue
if (-not $py) { $py = Get-Command py -ErrorAction SilentlyContinue }
if (-not $py) { throw 'Python 3 not found on PATH' }

$argsList = @('tzmice.py', $Command)
if ($NoBanner) { $argsList += '--no-banner' }

switch ($Command) {
    'bait' { }
    'report' { }
    'update-iocs' {
        if ($DryRun) { $argsList += '--dry-run' }
    }
    'export' {
        $argsList += $(if ($Platform -eq 'sigma') { 'sigma' } else { 'sigma' })
        if ($OutDir) { $argsList += @('--out-dir', $OutDir) }
    }
    'ir' {
        $argsList += 'android'
        if ($Serial) { $argsList += @('--serial', $Serial) }
        if ($OutDir) { $argsList += @('--out-dir', $OutDir) }
        if ($Bugreport) { $argsList += @('--bugreport', $Bugreport) }
        if ($UseYara) { $argsList += '--use-yara' }
        if ($OutputJson) { $argsList += @('--output-json', $OutputJson) }
        if ($OutputSarif) { $argsList += @('--output-sarif', $OutputSarif) }
    }
    'trap' {
        $argsList += $Platform
        foreach ($r in $ApkRoot) { $argsList += @('--apk-root', $r) }
        foreach ($r in $ExportRoot) { $argsList += @('--export-root', $r) }
        foreach ($r in $Root) { $argsList += @('--root', $r) }
        foreach ($r in $ProfileRoot) { $argsList += @('--profile-root', $r) }
        if ($Bugreport) { $argsList += @('--bugreport', $Bugreport) }
        if ($InputCsv) { $argsList += @('--input', $InputCsv) }
        if ($Serial) { $argsList += @('--serial', $Serial) }
        if ($OfflineOnly) { $argsList += '--offline-only' }
        if ($SkipDns) { $argsList += '--skip-dns' }
        if ($UseYara) { $argsList += '--use-yara' }
        if ($OutputJson) { $argsList += @('--output-json', $OutputJson) }
        if ($OutputSarif) { $argsList += @('--output-sarif', $OutputSarif) }
    }
    'sweep' {
        foreach ($r in $ApkRoot) { $argsList += @('--apk-root', $r) }
        foreach ($r in $ExportRoot) { $argsList += @('--export-root', $r) }
        foreach ($r in $Root) { $argsList += @('--root', $r) }
        foreach ($r in $ProfileRoot) { $argsList += @('--profile-root', $r) }
        if ($Bugreport) { $argsList += @('--bugreport', $Bugreport) }
        if ($Serial) { $argsList += @('--serial', $Serial) }
        if ($OfflineOnly) { $argsList += '--offline-only' }
        if ($SkipDns) { $argsList += '--skip-dns' }
        if ($SkipAndroid) { $argsList += '--skip-android' }
        if ($SkipIos) { $argsList += '--skip-ios' }
        if ($UseYara) { $argsList += '--use-yara' }
        if ($OutputJson) { $argsList += @('--output-json', $OutputJson) }
        if ($OutputSarif) { $argsList += @('--output-sarif', $OutputSarif) }
    }
}

& $py.Source @argsList
exit $LASTEXITCODE
