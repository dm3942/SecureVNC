# SecureVNC code signing certificates

SecureVNC's programs and installers (server, viewer, recordings viewer, Share
Proxy and the MSIs) are signed with a SecureVNC code signing certificate. It
is issued by the **SecureVNC Root CA**, a private root run by the SecureVNC
project. Every signature has a timestamp from DigiCert, so it stays valid
after the certificate expires.

| File | What it is |
|---|---|
| [SecureVNC-Root-CA.crt](SecureVNC-Root-CA.crt) | The root CA certificate (DER). |
| [SecureVNC-Code-Signing.crt](SecureVNC-Code-Signing.crt) | The current code signing certificate (DER), CN=SecureVNC Project. |
| [SecureVNC-Root-CA.crl](SecureVNC-Root-CA.crl) | The root's certificate revocation list (DER), renewed every year. |

These files contain no private keys. The code signing certificate names them
as its issuer certificate (Authority Information Access) and its revocation
list (CRL Distribution Point), so Windows can fetch them from this page.

## Fingerprints

Check a downloaded certificate against these before trusting it.

**SecureVNC Root CA** (CN=SecureVNC Root CA, O=SecureVNC Project)

- Valid: 2026-12-03 to 2046-12-03
- Serial: `1E997E24128AB5972821ECF21410C7A2`
- SHA-1 (thumbprint): `D2CBE5DAAB1876D05539FDD04A38BB43B29528C5`
- SHA-256: `2A:9C:66:C7:FD:F2:1C:42:61:B9:D0:BC:B6:3E:DE:33:3A:67:23:A6:2D:A3:3F:AC:93:A1:CF:D7:9D:74:ED:9E`
- Key: RSA 4096. Allowed use: code signing only (extended key usage), so it
  can't vouch for web sites.

**Code signing certificate** (CN=SecureVNC Project, O=SecureVNC Project)

- Valid: 2026-12-03 to 2029-12-03
- Serial: `12AD890BF8ADBAC6F5255510C771E0C6`
- SHA-1 (thumbprint): `1DB6CD71C6C67B27CEEA414F47E98E8A1FB41011`
- SHA-256: `B1:1E:BC:E3:D7:19:53:CF:0E:4B:12:52:BC:CC:0F:9E:28:BD:95:01:1C:35:5C:D1:AC:A9:08:7F:37:0A:A6:A7`

In PowerShell:

```powershell
Get-FileHash .\SecureVNC-Root-CA.crt -Algorithm SHA256
(Get-AuthenticodeSignature .\securevnc-1.6.0-setup-64bit.msi).SignerCertificate | Format-List Subject, Issuer, Thumbprint
```

## Trusting the root

The SecureVNC installer adds the root to the computer's Trusted Root
Certification Authorities store and removes it on uninstall. To skip that,
untick "Trust programs signed by SecureVNC" in setup, or install with
`INSTALL_ROOT_CA=0`.

To trust it by hand instead, from an elevated PowerShell, after checking the
fingerprint:

```powershell
Import-Certificate -FilePath .\SecureVNC-Root-CA.crt -CertStoreLocation Cert:\LocalMachine\Root
```

To remove it:

```powershell
Remove-Item Cert:\LocalMachine\Root\D2CBE5DAAB1876D05539FDD04A38BB43B29528C5
```

Trusting the root doesn't change Microsoft SmartScreen, which judges
downloads by reputation; a downloaded installer may still show
"Windows protected your PC" (choose *More info*, check the publisher is
*SecureVNC Project*, then *Run anyway*).
