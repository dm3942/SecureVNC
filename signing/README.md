# Code signing

SecureVNC's programs, libraries and installers are signed with the
**SecureVNC Project** code signing certificate, issued by the **SecureVNC Root
CA**. Each signature is SHA-256 with an RFC 3161 timestamp from DigiCert
(`http://timestamp.digicert.com`), so signatures stay valid after the
certificate expires.

```
SecureVNC Root CA                      self-signed, RSA 4096, 20 years, code signing only
  └─ SecureVNC Project                 code signing, RSA 3072, 3 years
       └─ SecureVNC.exe, ... , *.msi   signed + DigiCert timestamp
```

| What | Where |
|---|---|
| Public certificates and CRL | [`docs/pki`](../docs/pki), served by GitHub Pages at <https://dm3942.github.io/SecureVNC/pki/> |
| Private keys | Only in the signing computer's Windows certificate store (CurrentUser\My) and in an encrypted backup in a password vault. **Never in this repository.** |
| Scripts that create and maintain the certificates, the CRL and the backups | `..\SecureVNC-pki` next to this repository (not published). See its README.md. |

The code signing certificate points to the root certificate
(Authority Information Access, `.../pki/SecureVNC-Root-CA.crt`) and to the CRL
(CRL Distribution Point, `.../pki/SecureVNC-Root-CA.crl`).

## Scripts in this repository

### `build-release.ps1` (repository root)

Builds signed release installers in one go:

1. MSBuild, Release, x64 and x86.
2. Signs the programs that go into the MSIs, in both
   `..\SecureVNC-build\Release\x64` and `\x86`: `SecureVNC.exe`,
   `SecureVNCViewer.exe`, `SecureVNCRecordings.exe`, `SecureVNCTls12.dll`,
   `screenhooks32.dll`, `screenhooks64.dll`, `hookldr.exe` and `setup-helper.dll`
   (the installer's custom actions). Microsoft's `sas.dll` keeps Microsoft's
   signature.
3. Builds `securevnc-<version>-setup-32bit.msi` and `-64bit.msi`
   (`wix-installer\make-msi.bat`).
4. Signs both MSIs ("SecureVNC <version> Setup", the name Windows shows in the
   administrator prompt).
5. Checks every signature.

```powershell
.\build-release.ps1                 # version from CHANGELOG.md
.\build-release.ps1 -SkipBuild      # sign and package what is already built
.\build-release.ps1 -Unsigned       # quick test build, nothing signed
```

### `signing\Sign-SecureVNCFiles.ps1`

Signs and checks files; `build-release.ps1` and the Share Proxy's
`installer\build-msi.ps1` both use it. It takes files and folders (`.exe`,
`.dll`, `.msi`; folders one level deep):

- not signed: signed (signtool, `/fd sha256 /tr http://timestamp.digicert.com /td sha256`);
- already signed with this certificate: left alone (`-Force` re-signs);
- signed by someone else: never touched.

Afterwards it checks each file: the signature is intact, made with the
expected certificate, timestamped, and the certificate chains to
`docs\pki\SecureVNC-Root-CA.crt`. The root doesn't need to be trusted on the
build computer for this check.

```powershell
.\signing\Sign-SecureVNCFiles.ps1 ..\SecureVNC-build\Release\x64\SecureVNC.exe
.\signing\Sign-SecureVNCFiles.ps1 .\binaries\msi -VerifyOnly
```

Which certificate it uses: `-Thumbprint`, else `SigningThumbprint` in
`..\SecureVNC-pki\pki.json`, else the newest valid *SecureVNC Project*
certificate issued by *SecureVNC Root CA* that has its private key in
CurrentUser\My. No password is asked: the key is in the Windows store.

It needs `signtool.exe` (Windows SDK, found automatically) and internet
access for the timestamp. If DigiCert is busy it tries three times.

### `publish-github.ps1`

Refuses to publish MSIs that aren't signed with a certificate from the
SecureVNC Root CA (it runs `Sign-SecureVNCFiles.ps1 -VerifyOnly`), and
allows the public `docs/pki/*.crt` files into the repository.

## The installer and the root CA

The MSIs install `docs\pki\SecureVNC-Root-CA.crt` into the computer's
**Trusted Root Certification Authorities** store (component
`CodeSigningRootCA` in `wix-installer\components.wxs`, using WiX's
IIS extension `Certificate` element) and remove it on uninstall. Windows then
shows SecureVNC's programs and later installers as signed by
*SecureVNC Project*. Setup has a tick box for it ("Trust programs signed by
SecureVNC"); silent installs use `INSTALL_ROOT_CA=0` to skip it.

Things to know:

- The very first install still shows an unknown publisher, because the root
  isn't trusted until that install has added it. Upgrades after that show
  *SecureVNC Project*.
- The root may only be used for code signing (its extended key usage), so it
  can't be abused to intercept web traffic. Anyone with its private key could
  still sign programs these computers would accept, which is why the keys
  never leave the signing computer and its encrypted backup.
- SmartScreen ("Windows protected your PC") goes by download reputation, not
  by a private root; that warning can still appear for downloads.

## Yearly and occasional tasks

All in `..\SecureVNC-pki` (see its README.md):

| When | Do |
|---|---|
| Every year, before the CRL's next update (in `pki.json`) | `.\Update-SecureVNCCrl.ps1`, then commit and push `docs/pki` |
| After creating or renewing certificates | `.\Backup-SecureVNCPki.ps1`, store the zip and password in the vault |
| Before the code signing certificate expires (3 years) | `.\New-SecureVNCPki.ps1 -NewSigningCert`, update the fingerprints in `docs/pki/index.md`, push |
| If the signing key may be compromised | `.\Update-SecureVNCCrl.ps1 -RevokeThumbprint <thumbprint> -Reason keyCompromise -CompromisedSince <date>`, then `-NewSigningCert`, push `docs/pki` |
