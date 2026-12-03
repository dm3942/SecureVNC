<#
.SYNOPSIS
  Publishes the SecureVNC source (server, viewer and installer) to GitHub
  (https://github.com/dm3942/SecureVNC).

.DESCRIPTION
  Run from anywhere; it works on the folder this script is in. The first run
  turns the folder into a git repository linked to the GitHub repository and
  builds on the commits already there (for example GitHub's starter README
  and LICENSE). Later runs commit whatever changed and push it.

  Only source and documentation are published: .gitignore keeps out build
  outputs, and builds go to ..\SecureVNC-build anyway (Directory.Build.props).
  Before committing, the script stops if anything staged is a program,
  library, installer, certificate or private key that is not on the allow
  list below, holds something that looks like a key or token, or is over
  50 MB. It warns (without stopping) about files that name a local user
  folder (C:\Users\...).

  The installers are published too: the 32-bit and 64-bit MSIs of the
  version in CHANGELOG.md (securevnc-<version>-setup-32bit.msi and -64bit.msi)
  are copied from ..\SecureVNC-build\msi to binaries\msi\, with
  binaries\msi\SHA256SUMS.txt. Older MSIs in binaries\msi\ are removed, so
  GitHub shows only the latest; earlier ones stay in the history. The script
  stops if either MSI is missing, its ProductVersion does not match, or it
  isn't signed with the SecureVNC code signing certificate (checked with
  signing\Sign-SecureVNCFiles.ps1 -VerifyOnly; build-release.ps1 signs).

  docs/pki (the public code signing certificates and CRL) is published with
  the source; GitHub Pages serves it at https://dm3942.github.io/SecureVNC/pki/.
  Private keys are never published: .gitignore keeps them out, and the check
  below stops on any key file.

  Pushing opens the Git Credential Manager sign-in the first time.

.PARAMETER MsiDir
  Where the MSIs are built. Default: ..\SecureVNC-build\msi

.PARAMETER MsiVersion
  Publish the MSIs of this version (x.y.z) instead of the CHANGELOG.md one.

.PARAMETER NoMsi
  Leave binaries\msi\ as it is: publish source and documentation only.

.PARAMETER Message
  Commit message. Default: "SecureVNC <version>" (the first "## SecureVNC
  x.y.z" heading in CHANGELOG.md).

.PARAMETER Tag
  Also tag the commit v<version> (from CHANGELOG.md) and push the tag. Works
  even when no files changed, to tag what is already published.

.PARAMETER DryRun
  Show what would be committed, without committing or pushing.

.PARAMETER RepoUrl
  GitHub repository. Default: https://github.com/dm3942/SecureVNC.git

.PARAMETER Branch
  Branch to publish to. Default: main.

.PARAMETER SourceDir
  The SecureVNC source folder. Default: the folder this script is in.

.EXAMPLE
  .\publish-github.ps1 -DryRun
  Shows what would be committed, without committing or pushing.

.EXAMPLE
  .\publish-github.ps1 -Message "SecureVNC 1.6.0: no VNC passwords" -Tag
  Commits, tags the commit v1.6.0 (from CHANGELOG.md) and pushes both.
#>
[CmdletBinding()]
param(
  [string]$Message,
  [string]$RepoUrl = 'https://github.com/dm3942/SecureVNC.git',
  [string]$Branch = 'main',
  [string]$SourceDir,
  [string]$MsiDir,
  [string]$MsiVersion,
  [switch]$NoMsi,
  [switch]$Tag,
  [switch]$DryRun
)

# 'Continue', not 'Stop': Windows PowerShell 5.1 turns git's stderr
# messages into terminating errors under 'Stop'. Exit codes are checked instead.
$ErrorActionPreference = 'Continue'

# Binary files that belong in the repository: some inherited from TightVNC,
# and the security assessment reports. Wildcards (-like) are allowed.
$AllowedBinaries = @(
  'wix-installer/files32/sas.dll',
  'wix-installer/files64/sas.dll',
  'tvnviewer/cmdline-help.docx',
  'docs/security/*.pdf',
  'docs/security/*.docx',
  'binaries/msi/*.msi',
  # Public code signing certificates (no keys), served by GitHub Pages.
  'docs/pki/SecureVNC-Root-CA.crt',
  'docs/pki/SecureVNC-Code-Signing.crt'
)
function Test-Allowed([string]$path) {
  foreach ($pattern in $AllowedBinaries) { if ($path -like $pattern) { return $true } }
  return $false
}
$BlockedExtensions = '.exe', '.dll', '.lib', '.pdb', '.obj', '.ilk', '.exp', '.msi',
                     '.wixobj', '.wixpdb', '.pch', '.ipch', '.zip', '.7z', '.docx', '.pdf',
                     '.pfx', '.p12', '.key', '.pem', '.cer', '.crt', '.jsonl'
$MaxFileBytes = 50MB

function Invoke-Git {
  & git @args
  if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed (exit $LASTEXITCODE)" }
}

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
  throw 'git was not found. Install Git for Windows: https://git-scm.com/download/win'
}

# Windows PowerShell 5.1 can leave $PSScriptRoot empty in parameter defaults.
if (-not $SourceDir) { $SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
if (-not $SourceDir -or -not (Test-Path -LiteralPath $SourceDir)) {
  throw "Source folder not found: '$SourceDir'"
}
$SourceDir = (Resolve-Path -LiteralPath $SourceDir).Path
Set-Location -LiteralPath $SourceDir
if ((Get-Location).Path -ne $SourceDir) { throw "Could not change to $SourceDir" }
if (-not (Test-Path 'tightvnc2019.sln')) {
  throw "$SourceDir does not look like the SecureVNC source folder (no tightvnc2019.sln)."
}
if (-not (Test-Path '.gitignore')) {
  throw '.gitignore is missing: it keeps build outputs out of the repository.'
}
$heading = Select-String -Path 'CHANGELOG.md' -Pattern '^## SecureVNC (\d+\.\d+\.\d+)' -ErrorAction SilentlyContinue |
           Select-Object -First 1
$version = if ($heading) { $heading.Matches[0].Groups[1].Value } else { $null }
Write-Host "Source:  $SourceDir"
Write-Host "Version: $(if ($version) { $version } else { '(no "## SecureVNC x.y.z" heading in CHANGELOG.md)' })"
Write-Host "GitHub:  $RepoUrl ($Branch)"

# --- Repository setup (first run only) -------------------------------------
if (-not (Test-Path '.git')) {
  Write-Host 'First run: creating the local repository.'
  Invoke-Git init -q -b $Branch
}
# Files are stored with LF and checked out with CRLF; don't warn about every one.
Invoke-Git config core.safecrlf false

$remote = (& git remote get-url origin 2>$null)
if (-not $remote) {
  Invoke-Git remote add origin $RepoUrl
} elseif ($remote -ne $RepoUrl) {
  throw "origin is $remote, not $RepoUrl. Fix it with: git remote set-url origin $RepoUrl"
}

# Commit as the GitHub account's no-reply address unless an identity is set,
# so no personal e-mail address goes into the public history.
if (-not (& git config user.name))  { Invoke-Git config user.name 'dm3942' }
if (-not (& git config user.email)) { Invoke-Git config user.email 'dm3942@users.noreply.github.com' }

Write-Host 'Fetching GitHub...'
Invoke-Git fetch -q origin
$remoteHead = (& git rev-parse --verify -q "origin/$Branch" 2>$null)
$localHead  = (& git rev-parse --verify -q HEAD 2>$null)
if ($remoteHead -and -not $localHead) {
  # Build on the commits already on GitHub. The files here stay as they are;
  # only the index moves, so the next commit holds the local files.
  Invoke-Git reset -q --mixed "origin/$Branch"
  Invoke-Git branch -q --set-upstream-to "origin/$Branch"
} elseif ($remoteHead -and $localHead) {
  $behind = [int](& git rev-list --count "HEAD..origin/$Branch")
  if ($behind -gt 0) {
    throw "GitHub has $behind commit(s) that are not here (made on github.com?). Run 'git pull --rebase' in $SourceDir, then publish again."
  }
}

# --- Installers --------------------------------------------------------------
# Reads an MSI's ProductVersion (Windows Installer COM, read-only).
function Get-MsiProductVersion([string]$path) {
  $installer = New-Object -ComObject WindowsInstaller.Installer
  $db = $installer.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $installer, @($path, [int]0))
  $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db,
    @("SELECT Value FROM Property WHERE Property='ProductVersion'"))
  [void]$view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null)
  $record = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
  $value = [string]$record.GetType().InvokeMember('StringData', 'GetProperty', $null, $record, @([int]1))
  [void]$view.GetType().InvokeMember('Close', 'InvokeMethod', $null, $view, $null)
  [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
  return $value.Trim()
}

if (-not $NoMsi) {
  if (-not $MsiDir) { $MsiDir = Join-Path (Split-Path -Parent $SourceDir) 'SecureVNC-build\msi' }
  $msiVer = if ($MsiVersion) { $MsiVersion } else { $version }
  if (-not $msiVer) { throw 'No version for the MSIs: add a "## SecureVNC x.y.z" heading to CHANGELOG.md, or use -MsiVersion or -NoMsi.' }
  $msiNames = "securevnc-$msiVer-setup-32bit.msi", "securevnc-$msiVer-setup-64bit.msi"
  $target = Join-Path $SourceDir 'binaries\msi'
  foreach ($name in $msiNames) {
    $src = Join-Path $MsiDir $name
    if (-not (Test-Path -LiteralPath $src)) {
      throw "$src not found. Build the $msiVer installers (wix-installer\make-msi.bat), or use -MsiVersion or -NoMsi."
    }
    $productVersion = Get-MsiProductVersion $src
    if ($productVersion -ne "$msiVer.0" -and $productVersion -ne $msiVer) {
      throw "$name has ProductVersion $productVersion, not $msiVer. Rebuild it."
    }
  }
  # Only signed installers go out (build-release.ps1 signs them).
  $verify = Join-Path $SourceDir 'signing\Sign-SecureVNCFiles.ps1'
  try {
    & $verify -Path ($msiNames | ForEach-Object { Join-Path $MsiDir $_ }) -VerifyOnly
  } catch {
    throw "The installers are not properly signed. Build them with build-release.ps1.`n$_"
  }
  if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
  # Only the latest installers on GitHub; older ones stay in the history.
  Get-ChildItem -LiteralPath $target -Filter '*.msi' | Where-Object { $msiNames -notcontains $_.Name } |
    ForEach-Object { Write-Host "Removing older installer: binaries/msi/$($_.Name)"; Remove-Item -LiteralPath $_.FullName }
  $sums = @()
  foreach ($name in $msiNames) {
    $src = Join-Path $MsiDir $name
    $dst = Join-Path $target $name
    Copy-Item -LiteralPath $src -Destination $dst -Force
    $hash = (Get-FileHash -LiteralPath $dst -Algorithm SHA256).Hash.ToLowerInvariant()
    $sums += "$hash  $name"
    Write-Host ("Installer: binaries/msi/{0} ({1:N1} MB)" -f $name, ((Get-Item -LiteralPath $dst).Length / 1MB))
  }
  # Same format as sha256sum; check on Windows with Get-FileHash.
  [IO.File]::WriteAllText((Join-Path $target 'SHA256SUMS.txt'), (($sums -join "`n") + "`n"))
}

# --- Stage and check -------------------------------------------------------
Invoke-Git add -A
$staged = @(& git diff --cached --name-only --diff-filter=ACMR)
if ($LASTEXITCODE -ne 0) { throw 'git diff failed' }

$problems = @()
foreach ($f in $staged) {
  $ext = [IO.Path]::GetExtension($f).ToLowerInvariant()
  if ($BlockedExtensions -contains $ext -and -not (Test-Allowed $f)) {
    $problems += "build output, binary or certificate: $f"
  }
  $item = Get-Item -LiteralPath $f -ErrorAction SilentlyContinue
  if ($item -and $item.Length -gt $MaxFileBytes) {
    $problems += "over 50 MB: $f"
  }
}
$keyHits = @(& git grep --cached -l -I -E 'BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY|ghp_[A-Za-z0-9]{30}|github_pat_[A-Za-z0-9_]{30}' 2>$null)
foreach ($k in $keyHits) { $problems += "looks like it holds a private key or token: $k" }

if ($problems) {
  Invoke-Git reset -q
  Write-Host ''
  Write-Host 'Not published. Remove these files, add them to .gitignore or to $AllowedBinaries:' -ForegroundColor Red
  $problems | ForEach-Object { Write-Host "  $_" }
  exit 1
}

# Local folders in text files are worth a look, but often harmless.
$pathHits = @(& git grep --cached -l -I -i -E 'C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?(Documents|Desktop|AppData|Tools)' 2>$null)
if ($pathHits) {
  Write-Host ''
  Write-Host 'Note: these files name a local user folder (C:\Users\...). Check they are fine to publish:' -ForegroundColor Yellow
  $pathHits | ForEach-Object { Write-Host "  $_" }
}

$status = @(& git status --short)
if (-not $status) {
  Write-Host 'Nothing changed since the last publish.'
  $unpushed = if ($remoteHead) { [int](& git rev-list --count "origin/$Branch..HEAD") } else { 1 }
  if ($unpushed -eq 0 -and -not $Tag) { exit 0 }
} else {
  Write-Host ''
  Write-Host "Changes to publish ($($status.Count) files):"
  $status | Select-Object -First 40 | ForEach-Object { Write-Host "  $_" }
  if ($status.Count -gt 40) { Write-Host "  ... and $($status.Count - 40) more" }
}

# --- Version tag -----------------------------------------------------------
$tagName = $null
if ($Tag) {
  if (-not $version) { throw 'No "## SecureVNC x.y.z" heading found in CHANGELOG.md for -Tag.' }
  $tagName = "v$version"
  if (& git tag -l $tagName) { throw "Tag $tagName already exists. Add a new version to CHANGELOG.md or publish without -Tag." }
  if (& git ls-remote --tags origin "refs/tags/$tagName") { throw "Tag $tagName is already on GitHub." }
  Write-Host "Tag: $tagName"
}

if ($DryRun) {
  Invoke-Git reset -q
  Write-Host ''
  Write-Host 'Dry run: nothing committed or pushed.' -ForegroundColor Yellow
  exit 0
}

# --- Commit and push -------------------------------------------------------
if ($status) {
  if (-not $Message) {
    $Message = if ($version) { "SecureVNC $version" } else { 'Update SecureVNC source' }
  }
  Invoke-Git commit -q -m $Message
}
if ($tagName) { Invoke-Git tag -a $tagName -m "SecureVNC $version" }

Write-Host 'Pushing to GitHub...'
Invoke-Git push -u origin $Branch
if ($tagName) { Invoke-Git push origin $tagName }

Write-Host ''
Write-Host "Published: $($RepoUrl -replace '\.git$','')/tree/$Branch" -ForegroundColor Green
if ($tagName) { Write-Host "Tag:       $($RepoUrl -replace '\.git$','')/releases/tag/$tagName" -ForegroundColor Green }
