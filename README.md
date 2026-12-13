<img src="docs/securevnc-icon.png" alt="SecureVNC icon" width="96" align="right">

# SecureVNC

**SecureVNC is a fork of [TightVNC](https://www.tightvnc.com/).** It uses
chenall's TightVNC repository, <https://github.com/chenall/tightvnc>, as its
baseline: TightVNC 2.8.81 by GlavSoft LLC, plus INI-file configuration. On top
of that come the security changes listed below and in
[CHANGELOG.md](CHANGELOG.md). It is free software under the GNU General Public
License version 2, like TightVNC. SecureVNC is not made or supported by
GlavSoft LLC.

SecureVNC is **not compatible with TightVNC** or other VNC software. A
connection opens with SecureVNC's own version message instead of the RFB one,
so SecureVNC Server accepts only SecureVNC Viewer and its own web viewer, and
SecureVNC Viewer connects only to SecureVNC Server.

Compared with the baseline, SecureVNC has:
- Windows logon only, instead of shared 8-character VNC passwords;
- mandatory TLS 1.3 encryption for every connection (with a warned fallback
  to TLS 1.2 on older Windows only: the server's TLS 1.2 code is in
  `SecureVNCTls12.dll`, installed and loaded only on Windows without TLS 1.3);
  nothing is ever sent unencrypted;
- an HTTPS web viewer with single-file transfer, and optional authenticator
  app codes (TOTP) for its logons;
- session recording and session sharing;
- saved credentials tied to one computer;
- CA-issued server certificates;
- reset options;
- firewall rules limited to the two ports and the local subnet;
- and more.

Viewers log on with their Windows accounts; there are no shared VNC passwords. Versions were numbered
TightVNC 2.9.0 and 2.9.1 during development; SecureVNC started at 1.0; [CHANGELOG.md](CHANGELOG.md) lists every version since.

| Program | File | Was |
|---|---|---|
| SecureVNC Server (and its service, `SecureVNC`) | `SecureVNC.exe` | `tvnserver.exe`, service `tvnserver` |
| SecureVNC Viewer | `SecureVNCViewer.exe` | `tvnviewer.exe` |
| SecureVNC Recordings Viewer | `SecureVNCRecordings.exe` | `tvnrecview.exe` |

## Who may connect

The installer creates two local groups. Add accounts or domain groups to them
(Computer Management, Local Users and Groups, or
`net localgroup "SecureVNC Users" DOMAIN\user /add`):

| Group | Access |
|---|---|
| `SecureVNC Users` | Full control |
| `SecureVNC View-only Users` | View only; members of both groups get full control |

Nobody else may log on, so the installer asks for members while
`SecureVNC Users` is empty. Other groups can be named on the Security tab of the
server settings. When a logon is refused, the log says which groups the
account is not a member of.

## Which Windows session viewers see

The Administration tab of the server settings chooses it (service only):

| Setting | Viewers see |
|---|---|
| Only connect to the console session (default) | the console, never a Remote Desktop session |
| Active session | the console if someone uses it, else the newest Remote Desktop session, kept while viewers are connected |
| Follow the active session | whichever session is active, switching when it changes |
| Connect like Remote Desktop Connection | the session of the account they logged on with: their console or Remote Desktop session, or the logon screen of an unused console. Never someone else's session, and nobody is disconnected or locked out for them |

Remote Desktop Services must be running for Remote Desktop sessions, but SecureVNC
does not need a firewall rule for port 3389. "Don't allow session switching" and
"Restrict session switching to" a group control who may pick another session
from the viewer's Sessions list. The group box offers "SecureVNC Admins"; it
applies only once "Restrict session switching to" is ticked (off by default).

### Starting a Windows session

In the "Connect like Remote Desktop Connection" mode, the server can start a session itself when an
account has none to show. It can reconnect the account's disconnected session, or on Windows Server
start a new one.

- **What the user does:** nothing extra. The web logon and saved credentials already give the server
  the password. A viewer that logged on with its Windows logon prompt sends the password it typed.
  One that used the current Windows logon asks for the password once (SecureVNC Viewer 1.4.5 or later).
- **How the server does it:** Windows only creates sessions for Remote Desktop connections. So the
  SecureVNC service signs the user in through its own Remote Desktop (`127.0.0.2`), from a helper
  process that nobody sees.
  - Only SecureVNC's port is used from the network: no firewall rule for 3389 is needed.
  - Nothing of the service is redirected into the session, and its sound stays in the session.
- **How long it lasts:** the hidden connection stays while the user's viewers are connected. Two
  minutes after the last one leaves it disconnects, and the user stays signed in to Windows, as when
  Remote Desktop Connection is closed. Their next logon reconnects the session.

The server needs:
- Remote Desktop turned on in Settings, with Remote Desktop Services running.
- The account allowed to log on through Remote Desktop Services. On a server, that means the account
  is in Remote Desktop Users or Administrators.

On Windows 10 and 11, a session is never started while someone else is signed in and active, because
Windows allows one active session there and would disconnect them.

## Upgrading from TightVNC

Installing SecureVNC removes any TightVNC installation, whatever its version,
including the TightVNC 2.9.x development builds. On first start, SecureVNC
copies the TightVNC settings (`Software\TightVNC` to `Software\SecureVNC`) and
known hosts. It keeps using the same self-signed certificates, renamed
"SecureVNC Server" and "SecureVNC Viewer", so their thumbprints don't change
and viewers that trusted a server still do. Logs move to `%APPDATA%\SecureVNC`
and `%ProgramData%\SecureVNC`. Every computer has to be switched to SecureVNC,
because TightVNC viewers and servers can't connect to it.

## Icon

<img src="docs/securevnc-tray-icons.png" alt="Tray icons: idle, connected, disabled" width="232">

The icon is a quartered shield, inspired by the Windows Security shield, in
green, blue, orange and purple with a green tick. In the notification area the
shield has a grey rim when the server is idle, a gold rim while viewers are
connected, and turns grey when the server is disabled. `docs/make_icons.py`
draws all the icons and the About-box logos (Python with Pillow); it writes
them next to itself.

## Building

SecureVNC builds on Windows 10 or 11 (x64) with the Microsoft C++ compiler.
Nothing else needs downloading: zlib and libjpeg are in this repository, and
everything else comes from the Windows SDK (no ATL, MFC or NuGet packages).

### What you need

| Tool | Version | Needed for |
|---|---|---|
| Visual Studio 2022 Build Tools, workload "Desktop development with C++" (MSVC v143, x86 and x64 compilers) | 17.x | everything. Visual Studio 2022 or 2026 Community/Professional with the same workload also works |
| Windows SDK | **10.0.26100** | everything. Several projects link from this SDK version's folder, so install this exact version (others may be installed alongside) |
| WiX Toolset | 3.14 | the MSI installers only |
| Git | any | cloning |
| Python 3 | any | only when changing the web viewer in `http-server-lib/web` (run `make_webcontent.py` to regenerate `WebContent.cpp`) |

### Installing the compiler from the command line

In an **administrator** PowerShell window, download the Visual Studio 2022
Build Tools installer and install the C++ compiler and the Windows SDK
10.0.26100 without any prompts (about 5 GB; it takes a while and returns when
done):

```powershell
Invoke-WebRequest https://aka.ms/vs/17/release/vs_BuildTools.exe -OutFile $env:TEMP\vs_BuildTools.exe
Start-Process -Wait -FilePath $env:TEMP\vs_BuildTools.exe -ArgumentList `
  '--quiet','--wait','--norestart','--nocache',
  '--add','Microsoft.VisualStudio.Workload.VCTools',
  '--add','Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
  '--add','Microsoft.VisualStudio.Component.Windows11SDK.26100'
```

With winget (not available on Windows LTSC editions), the same in one line:

```powershell
winget install -e --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.26100"
```

To add the components to an existing Visual Studio instead, run the
Visual Studio Installer, choose Modify, tick "Desktop development with C++"
and, under Individual components, "Windows 11 SDK (10.0.26100.0)".

WiX Toolset 3.14 (installers only): unzip the binaries into a folder and put
it on the PATH, no installation needed:

```powershell
Invoke-WebRequest https://github.com/wixtoolset/wix3/releases/download/wix3141rtm/wix314-binaries.zip -OutFile $env:TEMP\wix314-binaries.zip
Expand-Archive $env:TEMP\wix314-binaries.zip -DestinationPath C:\Tools\wix314
$env:PATH += ';C:\Tools\wix314'
```

### Compiling

Build outputs go outside the source tree, to `SecureVNC-build` next to this
folder (set the `SECUREVNC_BUILD` environment variable, or pass
`/p:SecureVncBuildRoot=...` to MSBuild, to use another folder; see
`Directory.Build.props`). Build both Release x64 and Release x86: the
installers need both, because the 64-bit one also carries the 32-bit hooks.

The project files name older toolsets and SDKs, so pass the toolset and SDK
version on the command line. From a normal command prompt in this folder:

```bat
set MSBUILD="C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\amd64\MSBuild.exe"
%MSBUILD% tightvnc2019.sln -m -p:Configuration=Release -p:Platform=x64 -p:PlatformToolset=v143 -p:WindowsTargetPlatformVersion=10.0.26100.0
%MSBUILD% tightvnc2019.sln -m -p:Configuration=Release -p:Platform=x86 -p:PlatformToolset=v143 -p:WindowsTargetPlatformVersion=10.0.26100.0
```

(With full Visual Studio, `MSBuild.exe` is under
`C:\Program Files\Microsoft Visual Studio\2022\<edition>\MSBuild\Current\Bin\amd64`;
in a "Developer Command Prompt" plain `msbuild` works.)

Then the installers, with WiX on the PATH (replace X.Y.Z with the version):

```bat
cd wix-installer
make-msi.bat securevnc-X.Y.Z-setup-32bit securevnc-X.Y.Z-setup-64bit
```

| Output | Folder |
|---|---|
| `SecureVNC.exe`, `SecureVNCViewer.exe`, `SecureVNCRecordings.exe`, `setup-helper.dll`, `screenhooks64.dll` (64-bit) | `SecureVNC-build\Release\x64` |
| the same, 32-bit, with `hookldr.exe` and `screenhooks32.dll` (both installers use these) | `SecureVNC-build\Release\x86` |
| `securevnc-X.Y.Z-setup-32bit.msi`, `securevnc-X.Y.Z-setup-64bit.msi` | `SecureVNC-build\msi` |

The version number is set in each program's `.rc` file (`FILEVERSION`) and
recorded in [CHANGELOG.md](CHANGELOG.md).

### Signed release builds

Releases are code signed. `build-release.ps1` does all of the above and signs
as it goes: it builds x64 and x86, signs the programs, builds the two MSIs,
signs them (SHA-256, DigiCert timestamp) and checks every signature. It needs
the SecureVNC code signing certificate in the signing computer's certificate
store; see [signing/README.md](signing/README.md). The public certificates are
in [docs/pki](docs/pki) and at <https://dm3942.github.io/SecureVNC/pki/>.

```powershell
.\build-release.ps1
```

Note from the chenall fork this is based on: the server reads its settings
from a `SecureVNC.ini` next to `SecureVNC.exe` if there is one, otherwise from
the registry.

## Security assessments

Self-assessments of the server, viewer and web viewer against the ACSC
Secure by Design principles and the SOC 2 Trust Services Criteria are in
[docs/security](docs/security). They were written by the same person who made
the changes, so treat them as self-assessments, not an independent review.
The findings each later version fixes are listed in [CHANGELOG.md](CHANGELOG.md).

- [SecureVNC 1.0 Security Re-assessment (PDF)](docs/security/SecureVNC%201.0%20Security%20Re-assessment.pdf) ([Word](docs/security/SecureVNC%201.0%20Security%20Re-assessment.docx)), 4 November 2026, updated for 1.1: TightVNC 2.9.0 compared with SecureVNC 1.0 and 1.1, findings SBD-01 to SBD-21 and SOC 2 F-01 to F-19.
- [SAST: security assessment at rest, December 2026](docs/security/SAST-2026-12.md), 13 December 2026: a scanner's review of the SecureVNC and Share Proxy source (2 Critical, 2 High, 6 Medium), which findings were real, which were false positives and why, and the fixes in SecureVNC 1.7.1 and Share Proxy 1.7.2.

# Server certificate

Viewer sessions and web access use the same certificate: the one whose
thumbprint is set on the Web Access tab; otherwise a certificate issued by a
certificate authority Windows trusts, for server authentication and naming
this computer, with a usable private key, from Local Computer\Personal (found
automatically); otherwise the self-signed "SecureVNC Server" certificate.

# Resetting data

    SecureVNC.exe -reset-all [-silent]
    SecureVNCViewer.exe -reset-all [-silent]

| Option | SecureVNC.exe | SecureVNCViewer.exe |
|---|---|---|
| `-reset-settings` | registry settings | settings and connection history |
| `-reset-certificates` | own self-signed certificate and private key | own self-signed certificate and private key |
| `-reset-knownhosts` | â€” | remembered server thumbprints |
| `-reset-logs` | `SecureVNC.log` (and the old `tvnserver*.log`) | `SecureVNCViewer.log` (and the old `tvnviewer*.log`) |
| `-reset-recordings` | session recordings | â€” |
| `-reset-all` | all of the above | all of the above |

`--` works as well as `-`. The server resets the current user's
application-mode data, and also the service's computer-wide data when run as
an administrator. Certificates issued by a certificate authority,
`SecureVNC.ini` and `.vnc` files are never deleted. Uninstalling the server
runs `-reset-settings -reset-certificates -reset-logs`, which keeps
recordings. Uninstalling the viewer runs `-reset-all`. Upgrades reset nothing.

The service's text log is `%ProgramData%\SecureVNC\log\SecureVNC.log`, readable by
administrators only. It is written at level 3 (errors, warnings and normal messages) unless the
Administration tab or the `LogLevel` registry value sets another level; 0 turns it off. Errors,
warnings and normal messages also go to the Windows Application event log (source "SecureVNC").

# Installer firewall options

The installer adds two inbound Windows Firewall rules, each for one TCP port
rather than the whole program, for all network profiles (Domain, Private and
Public), and by default only for the local subnet:

| Rule | Port | Turned off with | Scope option |
|---|---|---|---|
| SecureVNC (viewer connections) | 5900, or `VALUE_OF_RFBPORT` | `SERVER_ADD_FIREWALL_EXCEPTION=0` (silent) or the setup checkbox | `SERVER_FIREWALL_SCOPE` |
| SecureVNC Web Access (web viewer, HTTPS) | 5800, or `VALUE_OF_HTTPPORT` | `WEB_ADD_FIREWALL_EXCEPTION=0` | `WEB_FIREWALL_SCOPE` |

A scope is any remote-address list Windows Firewall accepts, comma-separated
without spaces: `LocalSubnet` (the default), addresses, ranges, subnets, or `*`.
The web viewer rule is added only together with the server rule. Example:

    msiexec /i securevnc-1.6.0-setup-64bit.msi SERVER_FIREWALL_SCOPE=10.1.5.0/24 WEB_FIREWALL_SCOPE=10.1.5.20

# Installer code signing root

SecureVNC's programs and installers are signed by *SecureVNC Project*, a
certificate from the SecureVNC Root CA. The installer adds that root
certificate to the computer's Trusted Root Certification Authorities store, so
Windows shows the publisher, and removes it on uninstall. The root may only
vouch for code signing, not for web sites. To skip it, untick "Trust programs
signed by SecureVNC" in setup, or install with `INSTALL_ROOT_CA=0`:

    msiexec /i securevnc-1.6.0-setup-64bit.msi /qn INSTALL_ROOT_CA=0

Fingerprints and the certificate files: [docs/pki](docs/pki/index.md).

# Post-quantum encryption (installer option)

SecureVNC's TLS 1.3 connections (viewer, Web Access HTTPS, Share Proxy) use
Windows' own TLS. Windows 11 24H2/25H2 with the May 2026 update (KB5089573) or
later, and Windows Server 2025 with KB5099536, can agree the hybrid key
exchange **X25519MLKEM768** (X25519 plus ML-KEM-768), but Windows leaves it
off. Ticking "Enable post-quantum encryption (X25519MLKEM768) for TLS on this
computer" in setup (off by default), or installing with `ENABLE_PQC_TLS=1`,
puts it first in the computer's TLS group list, the same as
`Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0`:

    msiexec /i securevnc-1.7.0-setup-64bit.msi /qn ENABLE_PQC_TLS=1

- X25519, P-256 and P-384 stay in the list, so clients without ML-KEM still
  connect. The cipher is unchanged: TLS_AES_256_GCM_SHA384 first.
- The setting is computer-wide: other programs that use Windows TLS get it too.
  It takes effect for new connections at once, without a restart.
- Uninstalling removes the group again if setup added it.
- Group Policy (ECC Curve Order) overrides the local list; the install log says
  so. On a Windows without ML-KEM the option does nothing (logged).
- Check with `Get-TlsEccCurve`, or from a computer with OpenSSL 3.5:
  `openssl s_client -connect host:port -tls1_3 -groups X25519MLKEM768` shows
  "Negotiated TLS1.3 group: X25519MLKEM768".

The table shows what clients get, tested against the Share Proxy on port 443 with OpenSSL 3.5
(`openssl s_client -connect 127.0.0.1:443 -tls1_3 -groups <groups>`):

| Computer's TLS groups | Client offers only X25519MLKEM768 | Client offers only X25519 | Client offers both (current browsers) |
| --- | --- | --- | --- |
| Windows default: curve25519, NistP256, NistP384 | refused | X25519, TLS_AES_256_GCM_SHA384 | X25519, TLS_AES_256_GCM_SHA384 |
| Post-quantum enabled: **X25519_MLKEM768** first, then the defaults | **X25519MLKEM768**, TLS_AES_256_GCM_SHA384 | X25519, TLS_AES_256_GCM_SHA384 | **X25519MLKEM768**, TLS_AES_256_GCM_SHA384 |

The cipher is TLS_AES_256_GCM_SHA384 in every case. Clients without ML-KEM fall back to X25519.

To enable or disable it by hand, from an elevated PowerShell (it takes effect for new connections
at once, without a restart):

```powershell
Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0
```

```powershell
Disable-TlsEccCurve -Name X25519_MLKEM768
```

Check the list with `Get-TlsEccCurve`: `X25519_MLKEM768` should be first. Group Policy (Network >
SSL Configuration Settings > ECC Curve Order) overrides both the cmdlets and the installer option.

# Software Bill of Materials (SBOM)

Components built into the SecureVNC 1.6.0 binaries and installers (`SecureVNC.exe`,
`SecureVNCViewer.exe`, `SecureVNCRecordings.exe`, `SecureVNCTls12.dll` (Windows without
TLS 1.3 only), `setup-helper.dll`, the MSI packages):

| Component | Version | Supplier | Licence | Source in this repository | Used by |
|---|---|---|---|---|---|
| TightVNC, via [chenall/tightvnc](https://github.com/chenall/tightvnc), modified into SecureVNC | 2.8.81 base, released here as SecureVNC 1.6.0 | GlavSoft LLC; chenall; SecureVNC | GPL-2.0-or-later | everything not listed below | all |
| zlib | 1.2.13 (13 Oct 2022) | Jean-loup Gailly, Mark Adler | Zlib | `zlib/` | server, viewer (Tight/ZRLE encodings, file transfer compression) |
| libjpeg (IJG) | 9e (16 Jan 2022) | Independent JPEG Group (Thomas G. Lane, Guido Vollbeding) | IJG | `libjpeg/` | server, viewer (Tight JPEG encoding) |
| X11 region code | from X.Org (1987â€“1998) | The Open Group | X11 (MIT-style) | `region/x11region.*` | server (update regions) |
| X11 keysym definitions | keysymdef.h /main/28 (1998) | The Open Group | X11 (MIT-style) | `rfb/keysymdef.h` | server, viewer |
| MD5 (RFC 1321 reference, C++ port by Frank Thilo) | â€” | RSA Data Security, Inc. | RSA MD5 licence | `util/md5.*` | file transfer checksums (not used for security) |
| Mirage driver escape codes | 2003â€“2010 | DemoForge, LLC | copyright notice only | `desktop/DisplayEsc.h` | server (optional mirror driver) |
| WiX Toolset custom actions (WixUtilExtension, WixFirewallExtension, WixIIsExtension for the root certificate) | 3.14.1 | .NET Foundation / WiX Toolset | MS-RL | embedded in the MSI at build time | installer |

Web viewer (`http-server-lib/web`): no third-party code; it is served by the
server from `WebContent.cpp` and loads nothing from other sites.

Provided by Windows, not shipped: SChannel (`secur32`: TLS 1.3; the server
uses TLS 1.2 only on Windows older than Windows 11 / Server 2022, through
`SecureVNCTls12.dll`, for viewer and Share Proxy connections, and for web access
when "Also allow TLS 1.2 for older web browsers" is ticked; the viewer also
falls back to TLS 1.2, after asking, for servers on such Windows), CryptoAPI and
CNG (`crypt32`, `bcrypt`, `ncrypt`: certificates, random numbers, AES-GCM, RSA-OAEP),
SSPI Negotiate (Windows logon), GDI and GDI+ (screen capture,
recordings), Winsock, Windows Installer, Windows Firewall.

Build tools: Visual Studio 2022 Build Tools (MSVC toolset v143), Windows SDK
10.0.26100, WiX Toolset 3.14.1, Python 3 (generates `WebContent.cpp`).

Notes for maintainers: newer releases of zlib and libjpeg exist; check them
for security fixes before each release. None of the binaries or installers are
code-signed yet.
