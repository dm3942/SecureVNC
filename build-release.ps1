<#
.SYNOPSIS
  Builds signed SecureVNC release installers: compiles x64 and x86, signs the
  programs, builds the two MSIs, signs the MSIs and checks every signature.

.DESCRIPTION
  1. MSBuild tightvnc2019.sln, Release, x64 and x86 (output in
     ..\SecureVNC-build\Release\<platform>, see Directory.Build.props).
  2. Signs the programs and libraries that go into the installers, in both
     platform folders, with signing\Sign-SecureVNCFiles.ps1:
       SecureVNC.exe, SecureVNCViewer.exe, SecureVNCRecordings.exe,
       SecureVNCTls12.dll, screenhooks32.dll, screenhooks64.dll, hookldr.exe,
       setup-helper.dll (the installer's custom actions)
     Files already signed by the certificate are left alone, so a build that
     didn't change a file doesn't re-sign it. sas.dll (in wix-installer\files32
     and files64) is Microsoft's and keeps Microsoft's signature.
  3. Builds securevnc-<version>-setup-32bit.msi and -64bit.msi
     (wix-installer\make-msi.bat) in ..\SecureVNC-build\msi. They install
     docs\pki\SecureVNC-Root-CA.crt into the computer's trusted root store.
  4. Signs the two MSIs.
  5. Checks all signatures against docs\pki\SecureVNC-Root-CA.crt.

  Signing uses the code signing certificate in CurrentUser\My (made by
  ..\SecureVNC-pki\New-SecureVNCPki.ps1); no password is asked. Signing
  needs internet access for DigiCert's timestamp server.

  See signing\README.md for how the certificates work.

.PARAMETER Version
  Version for the MSI file names (x.y.z). Default: the first "## SecureVNC
  x.y.z" heading in CHANGELOG.md.

.PARAMETER SkipBuild
  Don't run MSBuild: sign and package what is already in the build folder.

.PARAMETER Unsigned
  Build the MSIs without signing anything (for a quick test build).
  publish-github.ps1 refuses unsigned MSIs.

.PARAMETER WixDir
  WiX 3 bin folder. Default: $env:WIX\bin, else C:\Users\PC\Tools\wix314.

.EXAMPLE
  .\build-release.ps1
#>
[CmdletBinding()]
param(
  [string]$Version,
  [switch]$SkipBuild,
  [switch]$Unsigned,
  [string]$WixDir,
  [string]$Thumbprint
)
$ErrorActionPreference = 'Stop'
$sourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$buildRoot = if ($env:SECUREVNC_BUILD) { $env:SECUREVNC_BUILD } else { Join-Path (Split-Path -Parent $sourceDir) 'SecureVNC-build' }
$buildRoot = [IO.Path]::GetFullPath($buildRoot)
$sign = Join-Path $sourceDir 'signing\Sign-SecureVNCFiles.ps1'
$signArgs = @{}
if ($Thumbprint) { $signArgs.Thumbprint = $Thumbprint }

if (-not $Version) {
  $heading = Select-String -Path (Join-Path $sourceDir 'CHANGELOG.md') -Pattern '^## SecureVNC (\d+\.\d+\.\d+)' | Select-Object -First 1
  if (-not $heading) { throw 'No "## SecureVNC x.y.z" heading in CHANGELOG.md; use -Version.' }
  $Version = $heading.Matches[0].Groups[1].Value
}
Write-Host "SecureVNC $Version, build folder $buildRoot"

# 1. Build
if (-not $SkipBuild) {
  $msbuild = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * `
    -requires Microsoft.Component.MSBuild -find 'MSBuild\**\Bin\amd64\MSBuild.exe' | Select-Object -First 1
  if (-not $msbuild) { throw 'MSBuild was not found (Visual Studio 2022 Build Tools).' }
  foreach ($platform in 'x64', 'x86') {
    Write-Host "Building $platform..."
    & $msbuild (Join-Path $sourceDir 'tightvnc2019.sln') /m /p:Configuration=Release /p:Platform=$platform `
      /p:PlatformToolset=v143 /p:WindowsTargetPlatformVersion=10.0.26100.0 /v:m /nologo |
      Where-Object { $_ -match ' error | warning MSB|-> ' }
    if ($LASTEXITCODE -ne 0) { throw "The $platform build failed." }
  }
}

# 2. Sign the programs before they go into the MSIs.
$shipped = 'SecureVNC.exe', 'SecureVNCViewer.exe', 'SecureVNCRecordings.exe', 'SecureVNCTls12.dll',
           'screenhooks32.dll', 'screenhooks64.dll', 'hookldr.exe', 'setup-helper.dll'
$programs = foreach ($platform in 'x64', 'x86') {
  foreach ($name in $shipped) {
    $file = Join-Path $buildRoot "Release\$platform\$name"
    if (Test-Path -LiteralPath $file) { $file }
  }
}
if (-not $Unsigned) {
  Write-Host 'Signing programs...'
  & $sign -Path $programs @signArgs
}

# 3. Build the MSIs.
if (-not $WixDir) { $WixDir = if ($env:WIX) { Join-Path $env:WIX 'bin' } else { 'C:\Users\PC\Tools\wix314' } }
if (-not (Test-Path -LiteralPath (Join-Path $WixDir 'candle.exe'))) { throw "WiX 3 not found in $WixDir; use -WixDir." }
$msiNames = "securevnc-$Version-setup-32bit", "securevnc-$Version-setup-64bit"
Write-Host 'Building the MSIs...'
$savedPath = $env:PATH
$env:PATH = "$WixDir;$env:PATH"
Push-Location (Join-Path $sourceDir 'wix-installer')
try {
  # .\ because cmd may not run scripts from the current folder
  # (NoDefaultCurrentDirectoryInExePath).
  $output = & cmd /c ".\make-msi.bat $($msiNames[0]) $($msiNames[1]) 2>&1"
  $failed = $LASTEXITCODE -ne 0 -or ($output -match 'error (CNDL|LGHT)\d+')
  $output | Where-Object { $_ -match 'error|warning' } | ForEach-Object { Write-Host "  $_" }
  if ($failed) { throw 'Building the MSIs failed.' }
} finally {
  Pop-Location
  $env:PATH = $savedPath
}
$msis = $msiNames | ForEach-Object { Join-Path $buildRoot "msi\$_.msi" }
foreach ($msi in $msis) { if (-not (Test-Path -LiteralPath $msi)) { throw "$msi was not built." } }

# 4 and 5. Sign the MSIs, then check everything.
if (-not $Unsigned) {
  Write-Host 'Signing the MSIs...'
  & $sign -Path $msis -Description "SecureVNC $Version Setup" @signArgs
  Write-Host 'Checking all signatures...'
  & $sign -Path (@($programs) + @($msis)) -VerifyOnly @signArgs
}
Write-Host ''
$msis | ForEach-Object { Write-Host ('{0}  {1:N1} MB' -f $_, ((Get-Item -LiteralPath $_).Length / 1MB)) -ForegroundColor Green }
if ($Unsigned) { Write-Host 'Not signed (-Unsigned).' -ForegroundColor Yellow }
