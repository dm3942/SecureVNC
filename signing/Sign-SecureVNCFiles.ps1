<#
.SYNOPSIS
  Signs SecureVNC programs, libraries and installers with the SecureVNC code
  signing certificate, timestamped by DigiCert, and checks the signatures.

.DESCRIPTION
  For each file (.exe, .dll, .msi; folders are searched one level deep):
    - signed by this certificate already: left alone (use -Force to re-sign);
    - signed by someone else (for example Microsoft's sas.dll): left alone,
      never re-signed;
    - not signed: signed with signtool, SHA-256 file digest, RFC 3161
      timestamp from -TimestampUrl (SHA-256).
  Then every file is checked (see -VerifyOnly).

  The certificate comes from the Windows store CurrentUser\My, where
  ..\SecureVNC-pki\New-SecureVNCPki.ps1 put it, so no password is needed.
  Which certificate: -Thumbprint, else the SigningThumbprint in
  ..\..\SecureVNC-pki\pki.json, else the newest valid "SecureVNC Project"
  certificate issued by "SecureVNC Root CA" that has its private key.

  Checking a signature (also on its own with -VerifyOnly):
    - the file's signature is intact (no "HashMismatch");
    - it is signed by the expected certificate and has a timestamp;
    - the certificate chains to docs\pki\SecureVNC-Root-CA.crt.
  The root doesn't have to be trusted on this computer for the check: the
  chain is built with that file as an extra root. (Windows itself trusts the
  signatures once the MSI has installed the root, or after importing
  SecureVNC-Root-CA.crt into "Trusted Root Certification Authorities".)

  Needs signtool.exe from the Windows 10/11 SDK, and internet access for the
  timestamp. The timestamp keeps signatures valid after the certificate
  expires (3 years) and after it is revoked as "superseded".

.PARAMETER Path
  Files and/or folders to sign.

.PARAMETER Thumbprint
  The code signing certificate's thumbprint (CurrentUser\My).

.PARAMETER Description
  Program name stored in the signature. Windows shows it in the
  administrator prompt (UAC) for an MSI. Default: SecureVNC.

.PARAMETER TimestampUrl
  RFC 3161 timestamp server. Default: http://timestamp.digicert.com

.PARAMETER Force
  Re-sign files already signed by this certificate.

.PARAMETER VerifyOnly
  Only check the signatures; sign nothing. Fails if a file isn't signed by
  the SecureVNC certificate.

.PARAMETER RootCertificate
  The root CA certificate to check against.
  Default: ..\docs\pki\SecureVNC-Root-CA.crt (next to this folder).

.EXAMPLE
  .\Sign-SecureVNCFiles.ps1 ..\..\SecureVNC-build\Release\x64\SecureVNC.exe

.EXAMPLE
  .\Sign-SecureVNCFiles.ps1 ..\..\SecureVNC-build\msi\securevnc-1.6.0-setup-64bit.msi -VerifyOnly
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)][string[]]$Path,
  [string]$Thumbprint,
  [string]$Description = 'SecureVNC',
  [string]$DescriptionUrl = 'https://github.com/dm3942/SecureVNC',
  [string]$TimestampUrl = 'http://timestamp.digicert.com',
  [string]$RootCertificate,
  [switch]$Force,
  [switch]$VerifyOnly
)
$ErrorActionPreference = 'Stop'
$signingDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$sourceDir = Split-Path -Parent $signingDir
if (-not $RootCertificate) { $RootCertificate = Join-Path $sourceDir 'docs\pki\SecureVNC-Root-CA.crt' }
$signableExtensions = '.exe', '.dll', '.msi'

function Get-SignToolPath {
  $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
  if ($onPath) { return $onPath }
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
  $found = Get-ChildItem -Path $kits -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
    Where-Object { $_.Directory.Name -eq 'x64' } |
    Sort-Object { [version]($_.Directory.Parent.Name -replace '[^0-9.]', '') } -Descending -ErrorAction SilentlyContinue |
    Select-Object -First 1
  if (-not $found) { throw 'signtool.exe was not found. Install the Windows 10/11 SDK (Signing Tools).' }
  return $found.FullName
}

# The code signing certificate (with private key) from CurrentUser\My.
function Get-SigningCertificate {
  if (-not $Thumbprint) {
    $state = Join-Path (Split-Path -Parent $sourceDir) 'SecureVNC-pki\pki.json'
    if (Test-Path -LiteralPath $state) { $Thumbprint = (Get-Content -LiteralPath $state -Raw | ConvertFrom-Json).SigningThumbprint }
  }
  if ($Thumbprint) {
    $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($Thumbprint -replace '\s', '')" -ErrorAction SilentlyContinue
    if (-not $cert) { throw "Code signing certificate $Thumbprint is not in CurrentUser\My. Restore it with SecureVNC-pki\Restore-SecureVNCPki.ps1." }
  } else {
    $now = Get-Date
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
      Where-Object { $_.Subject -like 'CN=SecureVNC Project,*' -and $_.Issuer -like 'CN=SecureVNC Root CA,*' -and
                     $_.HasPrivateKey -and $_.NotBefore -le $now -and $_.NotAfter -gt $now } |
      Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) { throw 'No SecureVNC code signing certificate in CurrentUser\My. Create one with SecureVNC-pki\New-SecureVNCPki.ps1.' }
  }
  if (-not $cert.HasPrivateKey) { throw "Certificate $($cert.Thumbprint) has no private key on this computer." }
  if ($cert.NotAfter -le (Get-Date)) { throw "Certificate $($cert.Thumbprint) expired on $($cert.NotAfter). Issue a new one (New-SecureVNCPki.ps1 -NewSigningCert)." }
  return $cert
}

# Checks one file's signature. Returns $null when it is good, else the reason.
function Test-SecureVNCSignature([string]$file, $expected, $root) {
  $sig = Get-AuthenticodeSignature -LiteralPath $file
  if ($sig.Status -eq 'NotSigned' -or -not $sig.SignerCertificate) { return 'not signed' }
  if ($sig.Status -eq 'HashMismatch') { return 'the file was changed after signing' }
  if ($sig.SignerCertificate.Thumbprint -ne $expected.Thumbprint) {
    return "signed by another certificate: $($sig.SignerCertificate.Subject) ($($sig.SignerCertificate.Thumbprint))"
  }
  if (-not $sig.TimeStamperCertificate) { return 'no timestamp' }
  # 'Valid' when the root is trusted here; otherwise Windows reports an
  # untrusted root, which the chain check below settles.
  if ($sig.Status -ne 'Valid' -and $sig.Status -ne 'UnknownError') { return "$($sig.Status): $($sig.StatusMessage)" }
  $chain = New-Object Security.Cryptography.X509Certificates.X509Chain
  $chain.ChainPolicy.RevocationMode = 'NoCheck'
  $chain.ChainPolicy.VerificationFlags = 'AllowUnknownCertificateAuthority'
  # A timestamped signature stays valid after the certificate expires, so
  # check an expired certificate's chain as it was while it was valid.
  if ($sig.SignerCertificate.NotAfter -lt (Get-Date)) {
    $chain.ChainPolicy.VerificationTime = $sig.SignerCertificate.NotAfter.AddMinutes(-1)
  }
  [void]$chain.ChainPolicy.ExtraStore.Add($root)
  [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid '1.3.6.1.5.5.7.3.3'))
  [void]$chain.Build($sig.SignerCertificate)
  $top = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
  if ($top.Thumbprint -ne $root.Thumbprint) { return "does not chain to $($root.Subject)" }
  $problems = @($chain.ChainStatus | Where-Object { $_.Status -ne 'UntrustedRoot' -and $_.Status -ne 'NoError' })
  if ($problems) { return "certificate chain: $(($problems | ForEach-Object { $_.StatusInformation.Trim() }) -join '; ')" }
  return $null
}

# Files to work on.
$files = foreach ($p in $Path) {
  $item = Get-Item -LiteralPath $p -ErrorAction Stop
  if ($item.PSIsContainer) {
    Get-ChildItem -LiteralPath $item.FullName -File | Where-Object { $signableExtensions -contains $_.Extension.ToLowerInvariant() }
  } else { $item }
}
$files = @($files | Sort-Object FullName -Unique)
if (-not $files) { throw "Nothing to sign in: $($Path -join ', ')" }

if (-not (Test-Path -LiteralPath $RootCertificate)) { throw "Root certificate not found: $RootCertificate" }
$root = New-Object Security.Cryptography.X509Certificates.X509Certificate2 (Resolve-Path -LiteralPath $RootCertificate).Path

if ($VerifyOnly) {
  # On a computer without the signing key, any certificate that chains to
  # the root will do.
  $cert = $null
  if ($Thumbprint) { $cert = Get-SigningCertificate }
  else { try { $cert = Get-SigningCertificate } catch { } }
} else {
  $cert = Get-SigningCertificate
  $signtool = Get-SignToolPath
  Write-Host "Signing with: $($cert.Subject) ($($cert.Thumbprint)), valid to $($cert.NotAfter.ToString('yyyy-MM-dd'))"
  $toSign = @()
  foreach ($f in $files) {
    $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
    if ($sig.SignerCertificate -and $sig.Status -ne 'HashMismatch') {
      if ($sig.SignerCertificate.Thumbprint -ne $cert.Thumbprint -and $sig.SignerCertificate.Issuer -ne $root.Subject) {
        Write-Host "  skipped (signed by $($sig.SignerCertificate.Subject)): $($f.Name)"
        continue
      }
      if ($sig.SignerCertificate.Thumbprint -eq $cert.Thumbprint -and -not $Force) {
        Write-Host "  already signed: $($f.Name)"
        continue
      }
    }
    $toSign += $f.FullName
  }
  if ($toSign) {
    # The timestamp server is sometimes busy: try a few times.
    $signArgs = @('sign', '/sha1', $cert.Thumbprint, '/s', 'My', '/fd', 'sha256', '/tr', $TimestampUrl, '/td', 'sha256',
                  '/d', $Description, '/du', $DescriptionUrl)
    for ($attempt = 1; ; $attempt++) {
      $saved = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
      $output = & $signtool @signArgs @toSign 2>&1 | ForEach-Object { "$_" }
      $exit = $LASTEXITCODE; $ErrorActionPreference = $saved
      if ($exit -eq 0) { break }
      if ($attempt -ge 3) { throw "signtool failed (exit $exit):`n$($output -join "`n")" }
      Write-Host "  signtool failed (attempt $attempt), retrying in $(5 * $attempt) s..."
      Start-Sleep -Seconds (5 * $attempt)
    }
    $toSign | ForEach-Object { Write-Host "  signed: $(Split-Path -Leaf $_)" }
  }
}

# Check every file (other publishers' files only need an intact signature).
$failed = @()
foreach ($f in $files) {
  $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName
  $ours = $sig.SignerCertificate -and $sig.SignerCertificate.Issuer -eq $root.Subject
  if (-not $ours -and $sig.SignerCertificate -and -not $VerifyOnly) {
    if ($sig.Status -ne 'Valid') { $failed += "$($f.Name): $($sig.Status) $($sig.StatusMessage)" }
    continue
  }
  $expected = if ($cert) { $cert } elseif ($sig.SignerCertificate) { $sig.SignerCertificate } else { $null }
  $problem = if ($expected) { Test-SecureVNCSignature $f.FullName $expected $root } else { 'not signed' }
  if ($problem) { $failed += "$($f.Name): $problem" }
  else { Write-Host "  verified: $($f.Name) (timestamp by $($sig.TimeStamperCertificate.GetNameInfo('SimpleName', $false)))" }
}
if ($failed) {
  throw "Signature check failed:`n  $($failed -join "`n  ")"
}
