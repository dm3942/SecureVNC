# Change log

SecureVNC is a fork of TightVNC. Its baseline is chenall's TightVNC
repository, <https://github.com/chenall/tightvnc>: TightVNC 2.8.81 by GlavSoft
LLC, plus INI-file configuration. Development builds were numbered TightVNC
2.9.0 and 2.9.1. SecureVNC restarts at version 1.0.

## SecureVNC 1.7.1 (test build): security assessment at rest (SAST) fixes

The file and product versions are 1.7.1.0 (installers `securevnc-1.7.1-setup-32bit.msi` and
`securevnc-1.7.1-setup-64bit.msi`). Fixes from the December 2026 code scan; the findings, the false
positives and the tests are in [docs/security/SAST-2026-12.md](docs/security/SAST-2026-12.md).

- **Quoted program paths (C1b, CWE-428).** The accept/reject prompt started
  `C:\Program Files\SecureVNC\SecureVNC.exe` without quotes, so Windows first tried `C:\Program.exe`;
  `hookldr.exe` was started the same way. `Process` now quotes the program path and passes it to
  Windows as the program name (`lpApplicationName`), so no caller can get this wrong. The prompt's
  peer address is quoted, and the Share Proxy user name shown in it has all whitespace, control
  characters and `"` replaced by `_`.
- **System DLLs from the system folder only (M5, CWE-427).** `uxtheme.dll`, `sas.dll`, `winsta.dll`
  and the other Windows DLLs loaded at run time came from the program's folder first, so a viewer
  run from Downloads could load a planted DLL. They now load from `System32` only
  (`win-system/SafeDllSearch.h`), and SecureVNC, the viewer, the recordings app and `hookldr.exe`
  limit the DLL search at start. SecureVNC's own DLLs (`screenhooks32/64.dll`, `SecureVNCTls12.dll`)
  are loaded by full path.
- **Unpredictable pipe and shared-memory names (M6).** The service's shared memory and the two
  private pipes were named from `srand(time(0))`. They now use 128 random bits (`BCryptGenRandom`,
  `win-system/RandomName.h`); the private pipes are created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, and
  the service refuses a shared-memory name that already exists, so another program cannot create
  them first.
- **Classic VNC challenge removed (M6).** `doVncAuth` and the VNC security type were unreachable since
  1.6.0 (VNC passwords were removed) and are now gone from the server.
- **zlib 1.4 (M3).** `zlib/` updated from 1.2.13 (2022) to 1.4 (November 2026). CVE-2026-4738 itself
  did not apply (it is in `contrib/infback9`, which SecureVNC does not include).
- **`getLocalIPAddrString` rewritten (M4).** It uses `getaddrinfo`/`getnameinfo` instead of the
  deprecated `gethostbyname`, and always ends its text inside the buffer (the old code could leave it
  unterminated, or write one byte before an empty buffer).
- Not changed, with reasons in the SAST page: the Defender scan, `Shell.cpp` and `RdpSessionHost.cpp`
  command lines (false positives), poco (not used) and the GitHub IP allow list (personal account).

## SecureVNC 1.7.0 (test build): post-quantum TLS option, console session first

The file and product versions are 1.7.0.0 (installers `securevnc-1.7.0-setup-32bit.msi` and
`securevnc-1.7.0-setup-64bit.msi`).

- **Post-quantum encryption (installer option, off by default).** Setup has a new tick box,
  "Enable post-quantum encryption (X25519MLKEM768) for TLS on this computer"; silent installs use
  `ENABLE_PQC_TLS=1`. It puts the hybrid key exchange X25519_MLKEM768 (X25519 plus ML-KEM-768) first
  in the computer's TLS group list, as `Enable-TlsEccCurve -Name X25519_MLKEM768 -Position 0` does.
  SecureVNC's TLS is Windows' own, so the viewer connection, Web Access HTTPS and the Share Proxy
  all use it with clients that offer it (current Chrome, Edge and Firefox do).
  - X25519, P-256 and P-384 stay as fallback for clients without ML-KEM. The cipher suites are not
    changed: TLS_AES_256_GCM_SHA384 stays first.
  - It needs Windows 11 24H2/25H2 with KB5089573 or later, or Windows Server 2025 with KB5099536;
    elsewhere setup logs that it was skipped. Group Policy (ECC Curve Order) overrides it, also
    logged. Uninstalling removes the group again if setup added it.
  - Tested: with the group enabled, `openssl s_client -tls1_3 -groups X25519MLKEM768` agreed
    X25519MLKEM768 with TLS_AES_256_GCM_SHA384, and a client offering only X25519 still connected.
- **Console session first.** On the Administration tab, "Only connect to the console session" is now
  the first Windows Sessions option and the default for new installations. Existing settings are
  kept.
- **Session switching group.** "Restrict session switching to" now offers "SecureVNC Admins". It
  stays unticked by default, so session switching is not restricted until an administrator ticks it.

## SecureVNC 1.6.0 (test build): no VNC passwords, authenticator codes for Web Access, no Extra Ports, code signing

The file and product versions are 1.6.0.0 (installers `securevnc-1.6.0-setup-32bit.msi` and
`securevnc-1.6.0-setup-64bit.msi` in `SecureVNC-build\msi`). It replaces the 1.5.1 test build, which
had only the Extra Ports and setup message changes. The new minor version marks the removal of VNC
passwords: Windows accounts are now the only way to log on.

- **Code signing.** The programs, libraries and both MSIs are signed by *SecureVNC Project*
  (SHA-256, with a DigiCert timestamp), a certificate issued by the new SecureVNC Root CA. The
  installer adds the root to the computer's Trusted Root Certification Authorities store and removes
  it on uninstall. The root may only vouch for code signing. Setup has a tick box for it, "Trust
  programs signed by SecureVNC"; silent installs skip it with `INSTALL_ROOT_CA=0`.
  - The public certificates and the CRL are in `docs/pki`, published at
    <https://dm3942.github.io/SecureVNC/pki/>. The code signing certificate names those addresses
    for its issuer (AIA) and its revocation list (CRL).
  - `build-release.ps1` builds, signs, packages, signs the MSIs and checks every signature.
    `signing/Sign-SecureVNCFiles.ps1` does the signing and checks. `publish-github.ps1` refuses
    unsigned MSIs. See `signing/README.md`.
- **Authenticator codes for Web Access (TOTP, off by default).** New setting on the Web Access tab:
  "Also require a code from an authenticator app (TOTP)" (`WebAccessRequireTotp`). When it is on, the
  logon page asks for a 6-digit code as well as the Windows user name and password. Codes are the
  standard ones (RFC 6238: HMAC-SHA1, 6 digits, 30 seconds), so Microsoft Authenticator, Google
  Authenticator, Yubico Authenticator (codes kept on a YubiKey) and others work. Viewer and Share
  Proxy logons are unchanged.
  - **Setting people up.** The tab's Authenticators... button lists the accounts that have an
    authenticator. Set Up... takes a Windows account name, shows a QR code and the key for typing,
    and saves the secret only after a correct code from the app, so a phone with the wrong time is
    caught at once. Each account has its own secret. Set-up and removal take effect at once (not
    with Apply). The tab refuses to turn the setting on while nobody has an authenticator.
  - **Storage.** Secrets are kept per account SID under `Software\SecureVNC\Server\WebTotp`
    (HKLM for the service, HKCU in application mode), in a key only SYSTEM and Administrators can
    read, and encrypted with DPAPI.
  - **Checks.** The code is checked after the password and before anything else happens for the
    account, such as signing in its Windows session. Codes one step either side of the current
    one are accepted for clock drift. A code works once: it, and any older code, is refused after a
    logon with it. A wrong code counts towards the account's failed-logon lockout like a wrong
    password, and towards the address ban. The page says only "Wrong user name, password or
    authenticator code", so it never confirms a password; the server log names the actual reason.
    An account with no authenticator cannot log on to Web Access while the setting is on.
  - Not included yet: backup codes (an administrator sets up a new authenticator instead).
- **Extra Ports removed.** The settings window no longer has the Extra Ports tab, and the server no
  longer starts extra listeners. Mappings left in the registry or INI file (`ExtraPorts`) are ignored,
  with a warning in the log, so no listener runs that the settings window cannot show.
- **VNC passwords removed.** The Server tab no longer has "Allow VNC password (not recommended)" or
  the primary and view-only password buttons, and the Web Access tab no longer has "Windows accounts
  only" (it is always on). Viewers, web browsers and Share Proxy users log on with Windows accounts
  only. `UseVncAuthentication` and passwords left in the registry or INI file are ignored, and saving
  the settings deletes the passwords.
- **Deprecated password options.** `-setservicevncpass` and `-setservicecontrolpass` are kept but no
  longer do anything: they save no password and exit with code 1. They print a message to the console
  they were started from, or show a message box when there is none. The server has ignored the
  control password since administrator approval replaced it. The installer properties
  `VALUE_OF_PASSWORD`, `VALUE_OF_VIEWONLYPASSWORD` and `VALUE_OF_CONTROLPASSWORD` are ignored the
  same way: nothing is saved, the install log says so, and the installation continues.
- **TightVNC Web Site shortcut removed.** The installer no longer puts `TightVNC Web Site.url` in the
  program folder or "TightVNC Web Site (original project)" in the Start menu, and removes both when
  upgrading. The TightVNC origin is still credited in the Readme, the source files' GPL headers and
  the programs' version information (GlavSoft LLC copyright).
- **Copyright notices name the SecureVNC project.** GlavSoft LLC's notice is kept unchanged, and the
  programs' version information now adds "Modifications (C) 2026 SecureVNC project contributors,
  github.com/dm3942/SecureVNC". The About boxes of the server and viewer say the same and that
  SecureVNC is an open-source project on GitHub, not a company. Their "TightVNC Web Site" button is
  now "SecureVNC Web Site" and opens <https://github.com/dm3942/SecureVNC>.
- **Encryption check.** Direct viewer connections are offered only the TLS tunnels, as before. The
  server now also stops any connection that reaches logon unencrypted, unless it is already inside
  HTTPS (Web Access) or the TLS link to the Share Proxy.
- **The setup message about "SecureVNC Users" is no longer cut off.** The installer's message box
  (WixUI's `ErrorDlg`, 270 x 105) had room for about five lines. `make-msi.bat` now runs
  `enlarge-error-dialog.ps1` after linking, which makes it 340 x 175 with a taller text area. The
  command in the message now reads `DOMAIN\user` (the backslash was lost) and says to use an elevated
  command prompt.

## SecureVNC 1.5.0 (test build): logon hardening, single-use share links, SecureVNC Admins

The file and product versions are 1.5.0.0 (installers `securevnc-1.5.0-setup-32bit.msi` and
`securevnc-1.5.0-setup-64bit.msi` in `SecureVNC-build\msi`). From `Security_Improvement_Options.md`.

### Server: logons

- **Web Access: Windows accounts only** (new setting `WebAccessWindowsAccountsOnly`, Web Access
  tab, **on by default**). The web page no longer accepts the shared VNC password with an empty user
  name, so every web logon names a person. The service never accepted it; this covers application mode.
- **The built-in Administrator account (RID 500, local or domain) is refused** on Web Access and for
  Share Proxy logons (prompted, saved credentials, session logons). Windows never locks it out, so
  password guessing against it never stops. The name is checked before the password is tried, so the
  refusal says nothing about the password. The Windows Auth tab says so, and that it is strongly
  recommended not to use it. Full control still defaults to the dedicated group SecureVNC Users.
- **Failed logons are limited per account, across all addresses**, as well as per address: 5 wrong
  passwords within 15 minutes refuse that account for 15 minutes after the last one (web logon,
  Share Proxy and session logons, administrator approval). The account is found by its SID, so
  `bob`, `COMPUTER\bob`, `.\bob` and `bob@domain` count together; names that are not accounts are
  only limited per address, and at most 10,000 accounts are tracked.

### Server: "Share session" links

- **Single use:** every Share session request makes a new link. The first browser that opens it
  watches, and it then stops working. Give each person their own link: the log names the link's
  number, who created it and the browser's address, so a link sent in a one-to-one chat attributes
  the viewer. Opening the page (a chat app's link preview) does not use a link up; its WebSocket does.
- **Link expiry in minutes** (`ShareLinkExpiryMinutes`, default 10; 0 = no time limit): an unused
  link stops working after that long.
- **Expires when the primary user session ends** (`ShareLinkEndsWithSession`, default on): unused
  links and everyone watching end with the shared session. Off: viewers keep watching after the
  sharer leaves, and unused links last until they expire.
- **Viewers at a time per shared session** (`ShareMaxViewers`, default 1, up to 20).
- At most 20 unused links per session; Stop sharing revokes them all and closes the shared views.

### Server: SecureVNC Admins

- New local group **SecureVNC Admins** (created by the installer). Only its members may change the
  server settings (the tray's administrator approval, and programs on the control pipe) and read
  the service log (`%ProgramData%\SecureVNC\log`: SYSTEM and SecureVNC Admins only). While the group
  has no members, elevated local Administrators may, as before, so an upgrade does not lock anyone
  out: add members to end that. The registry key itself is still Administrators-writable.

### Server: group membership checks

- **Group membership check frequency** (`GroupMembershipCheckHours`, Windows Auth tab, default 4;
  0 = only at logon). Connected viewers' Windows accounts are checked against the access groups as
  Windows reports them now (Authz, so nested and domain groups count): deleted, disabled or
  locked-out accounts and accounts no longer in the groups are disconnected; accounts now only in
  the view-only group become view-only. Accounts that cannot be checked (no domain controller) keep
  what they had.

## SecureVNC 1.4.9 (test build): monitors and zoom in Web Access

The file and product versions are 1.4.9.0 (installers `securevnc-1.4.9-setup-32bit.msi` and
`securevnc-1.4.9-setup-64bit.msi` in `SecureVNC-build\msi`).

### Server: Web Access viewer

- **Monitor buttons** when the computer has more than one monitor: "All monitors", then one
  numbered button per monitor (left to right; the tooltip gives its size and which is the main
  display). One chosen shows only that monitor and the page asks for updates of that monitor only.
  It uses the monitor layout message added in 1.4.8, so shared (view-only) sessions have it too.
- **Zoom**: next to "Actual size" / "Fit to window", a zoom group: "−" and "+" step through 25% to
  400%, and the level between them (the fitted scale while fitting) goes back to 100% when clicked.
  From 100% up, pixels stay sharp; below, the picture is smoothed.

## SecureVNC 1.4.8 (test build): no TLS 1.2 code in a server that has TLS 1.3; monitor layout

The file and product versions are 1.4.8.0 (installers `securevnc-1.4.8-setup-32bit.msi` and
`securevnc-1.4.8-setup-64bit.msi` in `SecureVNC-build\msi`).

### Server (hardening)

- **TLS 1.2 moved out of `SecureVNC.exe` into `SecureVNCTls12.dll`** (new project `tls12`). It holds
  the only code that asks Windows SChannel for TLS 1.2; `SecureVNC.exe` itself now asks for TLS 1.3
  only.
- **The installer puts the DLL only on Windows without TLS 1.3**: Windows 10, Windows Server 2019
  and older (Windows build below 20348, read from `CurrentBuildNumber` in the registry, because
  Windows Installer's own version properties stop at Windows 8.1). The component is transitive, so
  a repair or upgrade after an in-place upgrade to Windows 11 or Server 2022 removes it.
- **The server loads it only there**, and only from its own folder. On Windows with TLS 1.3 it is
  never loaded, even if the file is present (the log then says it can be deleted). On Windows
  without TLS 1.3 and without the DLL, the log says that viewers, web access and the Share Proxy
  cannot connect and that SecureVNC should be repaired.
- **Changes on Windows 11 and Windows Server 2022 or later:**
  - Viewer connections use TLS 1.3 only. A viewer on Windows 10 (or Server 2019) can no longer
    connect to such a server; before, it fell back to TLS 1.2 with a warning.
  - "Also allow TLS 1.2 for older web browsers" on the Web Access tab is greyed out and says TLS 1.2
    is not available. A setting saved earlier is kept but has no effect (logged at web server start).
- **No change on Windows 10 and Windows Server 2019**: TLS 1.2 as in 1.4.7, from the DLL.

### Server: monitor layout for viewers

- New SecureVNC message `0xFC000600` (`MONITORS_REQUEST` / `MONITOR_LIST`, `MonitorDefs` in
  `rfb/MsgDefs.h`): a viewer asks, and the server answers with each monitor's position and size in
  framebuffer coordinates and which one is the main display, left to right. Offered to every viewer.
  The Share Proxy 1.4.3 web viewer uses it for its monitor buttons, and asks for updates of the
  chosen monitor only.

### Viewer

- Unchanged: it keeps TLS 1.2 (compiled in from the same `tls12` source), so it can still reach
  servers on Windows without TLS 1.3, and asks before using it.

## SecureVNC 1.4.7 (test build): TLS 1.2 where it is needed, by choice

The file and product versions are 1.4.7.0 (installers `securevnc-1.4.7-setup-32bit.msi` and
`securevnc-1.4.7-setup-64bit.msi` in `SecureVNC-build\msi`).

### Server

- **Web Access: TLS 1.2 for older browsers, off by default.** New tick box on the Web Access tab:
  "Also allow TLS 1.2 for older web browsers. I understand the potential risks." (registry
  `WebAccessAllowTls12`). When it is ticked:
  - web access offers TLS 1.3 and TLS 1.2; browsers with TLS 1.3 still use it;
  - each browser that connects with TLS 1.2 is logged, and the server logs a warning at start;
  - on Windows without TLS 1.3 (Windows 10, Windows Server 2019 and older), web access now starts,
    with TLS 1.2. Without the tick it still refuses to start there, as before.
  - Changing it restarts the web server.
- **Share Proxy on Windows without TLS 1.3.** The connector used TLS 1.3 only, so a server on
  Windows 10 or Windows Server 2019 could not reach a Share Proxy at all. On such Windows it now
  uses TLS 1.2, which the proxy accepts only from addresses it allows (Share Proxy 1.4.2, `tls12`
  and `tls12AllowedHosts`). Windows with TLS 1.3 still uses TLS 1.3 only. When the handshake fails
  there, the status says the proxy must allow TLS 1.2 from this server's address.

## SecureVNC 1.4.6 (test build): text log on by default, Share Proxy in the Remote Desktop mode

The file and product versions are 1.4.6.0 (installers `securevnc-1.4.6-setup-32bit.msi` and
`securevnc-1.4.6-setup-64bit.msi` in `SecureVNC-build\msi`). 1.4.5's session start, tested on
Windows Server 2025, works: the viewer showed the new session of an account with no session.

### Server

- The text log (`%ProgramData%\SecureVNC\log\SecureVNC.log` for the service) is written at level 3
  (errors, warnings and normal messages such as logons) when no level is set. Until now the level was
  0 (no text log) unless set on the Administration tab. Uninstalling deletes the server settings, so
  after a reinstall the log stopped while the Windows event log went on.
- A level set to 0 still turns the text log off. The service then says so in the event log, with the
  file it would write and where to set the level.
- A text log that cannot be started is reported in the event log. It was ignored without a word.

### Share Proxy connector

- **"Connect like Remote Desktop Connection" through a Share Proxy.** A proxied viewer that logs on
  with a Windows account (prompted or saved credentials) now sees that account's own session, like
  SecureVNC Viewer and Web Access. When the account has none, the server starts or reconnects it with
  the password through the hidden Remote Desktop connection. Before, proxied viewers were left out
  of the mode and saw no session. Share-link viewers still see the session they were shared.
- Session requests now run on threads of their own, so the control channel keeps polling while
  Windows signs a user in. The server waits for those threads when it disconnects from a proxy.
- The server's settings report (HELLO and OPTIONS) also says:
  - `specialKeys`: whether Ctrl+Alt+Del and other special keys reach Windows (Block Ctrl+Alt+Del off);
  - `sessionMode`: `active`, `follow`, `console` or `user`;
  - `sessionSwitching` and `sessionSwitchingNote`: whether viewers may switch Windows sessions, and why
    not (application mode, console only, turned off), or the group that may.
- The report is sent again whenever the server's settings change, as before.

## SecureVNC 1.4.5 (test build): the server starts the Windows session itself

The file and product versions are 1.4.5.0 (installers `securevnc-1.4.5-setup-32bit.msi` and
`securevnc-1.4.5-setup-64bit.msi` in `SecureVNC-build\msi`). This replaces 1.4.4's Remote Desktop window
in the viewer: SecureVNC is the remote access tool, and the user never sees Remote Desktop.

### Server

- In the "Connect like Remote Desktop Connection" mode, an account with no session to show gets one.
  The service reconnects its disconnected session, or on Windows Server starts a new one, with the
  account's password:
  - **Web logon:** the password just typed. The logon page waits while Windows signs the user in.
  - **Saved credentials:** the saved password.
  - **SecureVNC Viewer 1.4.5:** the new logon type `SESSION_LOGON` (143). The viewer sends the
    Windows user name and password inside TLS.
  - **Windows logon prompt (SSPI):** gives the server no password, so it answers `SIGN_IN_NEEDED`
    to 1.4.5 viewers, which connect again with `SESSION_LOGON`.
- How: Windows creates sessions only for Remote Desktop connections.
  - The service starts `SecureVNC.exe -rdpsessionhost` in its own session. The request goes over
    the helper's standard input; the helper inherits only its two pipe handles.
  - The helper hosts the Windows Remote Desktop control (moved to `win-system/RdpControl`) on the
    service's own desktop, signed in to `127.0.0.2`, and reports each step on standard output.
    The server log records the steps as "Hidden Remote Desktop connection for ...".
  - The control redirects nothing (drives, printers, ports, smart cards, clipboard, devices). Sound
    stays in the session, and the control shows no warnings or prompts.
  - It gives up after 90 seconds. Windows' own reason is passed to the viewer or web page: wrong
    password, no right to log on through Remote Desktop Services, and so on.
- The hidden connection lasts while the account's session is shown. Two minutes after the last viewer
  has gone it disconnects: the user stays signed in, and the next logon reconnects.
- Unchanged:
  - one sign-in at a time;
  - nothing is started on Windows 10 and 11 while someone else is active;
  - Remote Desktop must be turned on and Remote Desktop Services running, but port 3389 needs no
    firewall rule.
- Removed from 1.4.4:
  - the Remote Desktop relay connection (tunnel 144);
  - the viewer's Remote Desktop window.

### Viewer

- After `SIGN_IN_NEEDED`:
  - With credentials typed in the Windows Logon prompt: connects again at once with them.
  - With the current Windows logon: asks for that account's password once (user name filled in),
    then connects again.
  - The password is kept in memory encrypted (`CryptProtectMemory`) until it is sent.
- The Windows Logon prompt now comes to the front with the cursor in the user name field. When the
  name is already filled in (the password prompt for starting a session), the cursor goes to the
  password field. A short timer in the prompt's own message loop does this once the prompt is shown.
  Tested: from a background process, the prompt became the foreground window with the caret in the
  right field.

### Fixed after the first test on Windows Server

- **The service crashed the moment Windows had signed the user in.**
  - The helper's bare `LOGGEDIN` report has no text. The empty text was converted with
    `Utf8StringStorage`, which throws on an empty buffer.
  - That happened in a background thread with no handler, so the service process ended.
  - Every viewer connection was reset ("Failed to recv data from socket"), and the helper lost its
    pipe and disconnected the new session (qwinsta: "Disc").
  - Fixed: the report text is parsed safely (`RdpSessionHost::parseReport`), and the reader and
    monitor threads catch everything. The password logon had the same empty-string trap.
- **A Remote Desktop security warning made the helper wait until its 90-second limit.** Nobody can
  answer it in the service. The helper now ends at once with that reason, and it always exits:
  closing the control waits at most five seconds.

### Tested on this PC

- **The helper process,** started the way the service starts it:
  - it gets its request on standard input;
  - it does not inherit other handles;
  - it starts the Remote Desktop control and reports back;
  - with nothing on port 3389 it ends with Windows' reason (516) and exits;
  - the service then forgets it.
- **Not tested:**
  - a real sign-in (Remote Desktop is off on this PC);
  - the helper running inside the service on Windows Server;
  - the two-minute disconnect.

## SecureVNC 1.4.4 (test build): sign in with Remote Desktop through SecureVNC

The file and product versions are 1.4.4.0 (installers `securevnc-1.4.4-setup-32bit.msi` and
`securevnc-1.4.4-setup-64bit.msi` in `SecureVNC-build\msi`), so they upgrade 1.4.3 in place.
Server and viewer both need 1.4.4 for the sign-in; either works with 1.4.3 as before.

### Viewer and server

- **Sign in with Remote Desktop** in the "Connect like Remote Desktop Connection" mode. When the
  Windows logon succeeds but the account has no session to show, the viewer says why and offers to
  sign in:
  - a disconnected session: Remote Desktop reconnects it;
  - no session on Windows Server, while someone else uses the console: Remote Desktop starts a new one.
  - On Windows 10 and 11 the sign-in is offered only when nobody else is signed in and active, because
    Windows allows one active session there and would disconnect them.
- **How it works:**
  - The viewer opens a second SecureVNC connection (new tunnel type `TLS_RDP_SIGN_IN`, TLS with the
    server's pinned certificate), logs on as the first one did, and hosts the Windows Remote Desktop
    control (mstscax.dll) connected to a local port, `127.0.0.2`.
  - After the logon, the server joins that connection to its own Remote Desktop port on
    `127.0.0.1` (the configured `PortNumber`, 3389 by default). Port 3389 needs no firewall rule;
    Remote Desktop must be turned on and Remote Desktop Services running.
  - Windows signs the user in with Network Level Authentication: the credentials typed for the
    SecureVNC logon are passed to it, so nothing is asked twice. With the current Windows logon or
    saved credentials, Windows asks.
  - Once signed in, the Remote Desktop window is minimized and a normal viewer connects. The server
    matches it to the new session by SID as in 1.4.3.
  - The minimized window must stay open: closing it disconnects the session (and its viewers), after
    asking.
- **Checks on the server:**
  - Only the service in this mode offers the new tunnel, and only after a Windows logon that the
    usual rules allow.
  - One sign-in may wait for its session at a time; another gets "try again in a minute".
  - The server watches for the new loopback Remote Desktop session. If it is signed in to with
    another account, or later changes hands, the connection is closed.
  - A sign-in that produces no session within three minutes is closed.
  - Remote Desktop turned off, or Remote Desktop Services not listening, is refused with that reason.
- New protocol values:
  - tunnel `TLS_IDENTITY_SIGN_IN` (143): a viewer that understands the sign-in. Older viewers keep
    the 1.4.3 messages.
  - tunnel `TLS_RDP_SIGN_IN` (144);
  - SecurityResult `SIGN_IN_NEEDED` (0x5349) with the reason.
- The web viewer does not offer the sign-in; it shows the reason as before.
- `SocketIPv4::cancelIo()`: ending a relay wakes reads blocked in other threads, which `shutdown()`
  does not do on Windows.

### Tested on this PC

- The Remote Desktop control, hosted in a window:
  - It is created: version 11 of the control; version 12 reports "not licensed" here, and the
    viewer falls back.
  - It is configured: CredSSP on, credentials and the authentication level set, all read back.
  - It connects to the local port and sends a Remote Desktop request.
  - Its disconnect event and the description of the disconnect reason reach the window.
- The server relay carries 200 KB each way intact, and ends promptly whichever side closes.
- Remote Desktop turned off is refused with the reason.

### Not tested

This PC runs Windows 11 Enterprise LTSC with Remote Desktop turned off, and SecureVNC is not
installed as a service here. Not tested:

- a real sign-in end to end;
- the session watch;
- Windows Server;
- whether a minimized Remote Desktop client keeps the session drawing for SecureVNC.

## SecureVNC 1.4.3 (test build): connect like Remote Desktop Connection

The file and product versions are 1.4.3.0 (installers `securevnc-1.4.3-setup-32bit.msi` and
`securevnc-1.4.3-setup-64bit.msi` in `SecureVNC-build\msi`), so they upgrade 1.4.2 in place.

### Server

- **"Connect like Remote Desktop Connection"** (a fourth Windows Sessions choice, `SessionMode` = 3,
  service only): each viewer sees the Windows session of the account it logged on with, matched by the
  account's SID, never by name:
  - signed in at the console (locked or not): the console session;
  - an active Remote Desktop session: that session, beside the user's own Remote Desktop window;
  - nobody uses the console: its logon screen, to sign in there. If someone else then signs in there,
    the viewers are disconnected.
  - Refused, with the reason shown in the viewer or on the web logon page, without disconnecting or
    locking anyone:
    - a disconnected session: "reconnect with Remote Desktop Connection first";
    - no session while someone else uses the console. On a workstation: "X is using this computer";
      on Windows Server: "sign in with Remote Desktop Connection first".
  - One session is shown at a time, so a viewer of another account is refused while it is shown.
  - When the session ends, is disconnected, or now belongs to someone else, all its viewers are
    disconnected rather than shown what replaced it.
  - Logons that have no Windows account (VNC passwords) are refused in this mode. Shared views,
    Share Proxy viewers and outgoing connections see whatever is shown.
  - The viewer's "Connect to the console session" and "Follow the active session" options are accepted
    and change nothing.
  - Choosing it in the settings explains that Remote Desktop Services needs to be running but no
    firewall rule for port 3389 is needed. The log warns at start if Remote Desktop Services is not
    running. Switching to this mode disconnects the viewers, which reconnect to their own sessions.
- **Session switching options** (Windows Sessions group, service only):
  - **Don't allow session switching** (`SessionSwitchingDisabled`, off by default).
  - **Restrict session switching to:** a group (`SessionSwitchingGroup`; empty means anyone with full
    control). Membership is checked with the viewer's Windows logon, including nested groups. Viewers
    that logged on another way cannot switch when a group is set. A group that does not exist has no
    members.
  - A viewer that may not switch now sees only the session shown in its Sessions list, not who else is
    signed in.
  - A viewer allowed to switch, who picks another session in this mode, is no longer tied to their own
    account's session until the last viewer leaves.
- Not yet: signing in to a *new* Remote Desktop session, or reconnecting a disconnected one, from the
  viewer. That is the next step: the viewer will sign in with the Windows Remote Desktop client,
  carried inside the SecureVNC connection, and the server will switch to the new session once it has
  checked that it belongs to the same account.

## SecureVNC 1.4.2 (test build): Windows session setting

The file and product versions are 1.4.2.0 (installers `securevnc-1.4.2-setup-32bit.msi` and
`securevnc-1.4.2-setup-64bit.msi` in `SecureVNC-build\msi`), so they upgrade 1.4.1 in place.

### Server

- **Windows Sessions setting** (Administration tab, service only; registry `SessionMode`):
  - **Active session, kept while viewers are connected** (0, the default and the behaviour so far): the
    console if someone uses it, else the newest Remote Desktop session, chosen when the first viewer
    connects.
  - **Follow the active session** (1): switches whenever another session becomes active, as the
    viewer's "Follow the active session" option does for one connection.
  - **Only connect to the console session** (2): viewers always see the console session and cannot
    switch to Remote Desktop sessions. The Sessions list still shows them, with switching turned off.
    The viewer's "Connect to the console session" and "Follow the active session" options are accepted
    and change nothing.
- Changing the setting takes effect at once and is logged. A session a viewer picked under the old
  setting no longer applies.

## SecureVNC 1.4.1 (test build): audio connection option

The file and product versions are 1.4.1.0 (installers `securevnc-1.4.1-setup-32bit.msi` and
`securevnc-1.4.1-setup-64bit.msi`), so they upgrade 1.4.0 in place.

### SecureVNC Viewer

- **"Play remote audio" connection option** (Display group of Connection Options, off by default).
  When it is on, the viewer starts the audio as soon as it connects, if the server allows audio. It is
  saved with the other connection options and in .vnc files (`playaudio=1`), and can be given on the
  command line (`-playaudio=yes`). The "Play remote audio" menu item turns the same option on and off.
- If the server stops the audio (for example, audio not allowed), the viewer does not ask again until
  you turn it on again.

## SecureVNC 1.4.0 (test build): SecureVNC groups

The file and product versions are 1.4.0.0 (installers `securevnc-1.4.0-setup-32bit.msi` and
`securevnc-1.4.0-setup-64bit.msi`), so they upgrade 1.3.1 in place. The matching proxy installer is
`SecureVNCShareProxy-1.4.0.0-x64.msi`, which renames its auditors group to `SecureVNC Auditors`.

- **Groups for Windows logon.** The installer creates the local groups `SecureVNC Users` (full control)
  and `SecureVNC View-only Users` (view only), each with a description, and keeps them on uninstall so
  their members stay. A member of both groups gets full control. While `SecureVNC Users` has no members,
  the installer says "Please add users to "SecureVNC Users" to allow access." (logged in silent
  installs).
- **The service uses these groups** instead of Remote Desktop Users and Administrators. On the Security
  tab, both group fields can now be edited in service mode too (`WindowsAuthFullAccessGroup` and
  `WindowsAuthViewOnlyGroup`; empty still means local Administrators and nobody). Settings saved by
  earlier versions with empty groups move to the new groups once (`AccessGroupsVersion` = 2). **After
  upgrading, add the accounts that used Remote Desktop Users or Administrators to `SecureVNC Users`.**
  A view-only group set by hand is kept.
- **Why a logon was refused.** The log, the viewer and the web logon page now say which groups the
  account is not a member of, for example `CONTOSO\jsmith is not a member of "SecureVNC Users" (full
  control) or "SecureVNC View-only Users" (view-only).`, and add when a group does not exist on the
  computer. A group that does not exist no longer makes every logon fail.

## SecureVNC 1.3.1 (test build): Share Proxy only mode

The file and product versions are 1.3.1.0 (installers `securevnc-1.3.1-setup-32bit.msi` and
`securevnc-1.3.1-setup-64bit.msi`), so they upgrade 1.3.0 in place.

- **Share Proxy only.** The Server tab's first option, which turns the main port (5900) and the extra
  ports on and off (`AcceptRfbConnections`), is now labelled "Listen for direct viewers". Untick it and
  turn the Share Proxy on, and the server opens no listening port for viewers: they reach it only
  through the proxy, over the server's own outbound connection. Web access (5800) is a separate option
  and stays off unless it is turned on.
- In that mode the tray icon stays normal and its status reads "Share Proxy only (no direct
  connections)" instead of "not listening", and the log says why nothing listens on the main port.

## SecureVNC 1.3.0 (test build): audio

The file and product versions are 1.3.0.0 (installers `securevnc-1.3.0-setup-32bit.msi` and
`securevnc-1.3.0-setup-64bit.msi`), so they upgrade 1.2.2 in place. The matching proxy installer is
`SecureVNCShareProxy-1.3.0.0-x64.msi`. Audio is off by default on the server, in the viewer and in
Share Proxy grants.

### Server

- **Audio of the shown session** (`EnableAudio`, off by default; "Let viewers hear this computer's
  audio" on the Server tab). The server captures what the shown Windows session plays (WASAPI loopback
  of its default playback device), only while a viewer has audio turned on, and lets the device go
  10 seconds after the last one stops. As a service it captures in the desktop process of the shown
  session, so it follows session switches. It sends 24 kHz audio as IMA ADPCM (about 192 kbit/s
  stereo) or 16-bit PCM, whichever the viewer asks for, in new messages `AUDIO_REQUEST` and `AUDIO`
  (0xFC000500, see `rfb/MsgDefs.h`) on their own thread: audio never holds up screen updates, and a
  missing or failing playback device only stops the audio, with the reason sent to the viewer.
  Turning audio on and off is logged with the user's name.
- **Share Proxy sessions** get audio only when their grant allows it as well (`audio` in the session
  request); shared views ("Share session" links, and the proxy's shared views) never do. The server
  reports `audio` in its options to the proxy.

### SecureVNC Viewer

- **"Play remote audio"** in the window menu, unticked at every connection and available only when
  the server allows audio. It plays through this computer's default output device, about a tenth of a
  second behind, and skips audio rather than fall more than half a second behind the picture. If the
  server stops the audio (no playback device there, for example), the viewer says why.

## SecureVNC 1.2.2 (test build): FileTransfers limits, syslog, proxy sessions

The file and product versions are 1.2.2.0 (installers `securevnc-1.2.2-setup-32bit.msi` and
`securevnc-1.2.2-setup-64bit.msi`), so they upgrade 1.2.1 in place. The matching proxy installer is
`SecureVNCShareProxy-1.2.0.0-x64.msi`.

- **FileTransfers age and size limits, like session recordings.** `FileTransfersMaxSizeGB` (default 2)
  and `FileTransfersRetentionDays` (1, 7 or 30 days, or 0 = size only; default 30), in the File Transfer
  Types dialog (Types... on the Server tab). A pair's age counts from its last transfer.
  `FileTransfersRetentionMB` from 1.2.1 is converted once (rounded up to whole GB).
- **Syslog server** (`SyslogServer`, Administration tab): the log's errors, warnings and messages also
  go to `host`, `host:port` or `[IPv6]:port` over UDP (port 514 by default), RFC 5424, facility local0,
  app name `SecureVNC`.
- **`filesignatures.json` is static:** only the copy beside `SecureVNC.exe` is used; a copy in
  `%ProgramData%\SecureVNC` is ignored.
- **Share Proxy saved credentials from .vnc files:** a "saved" proxy logon may carry the `credentials=`
  value of a .vnc file saved on the proxy computer; the server opens it for the proxy's MachineGuid and
  the proxy's address, then checks the logon as usual. Recordings logons accept it too.
- **Windows session switching through the Share Proxy,** for proxied sessions whose grant allows it
  (`sessionSwitch` in the session request) and that have control.
- **Fixed: Recordings Viewer sessions could stall the proxy channel** ("no poll" disconnects): the
  server no longer waits for a recordings session to finish while it handles the end of a session.
- **Removed: video window detection** (moved here from 1.2.1, whose installers did not include it).

## SecureVNC 1.2.1 (test build): Recordings Viewer and schedules

The file and product versions are 1.2.1.0 (installers `securevnc-1.2.1-setup-32bit.msi` and
`securevnc-1.2.1-setup-64bit.msi`), so they upgrade an installed 1.2 in place. The matching proxy
installer is `SecureVNCShareProxy-1.1.0.0-x64.msi`.

- **Recordings through the Share Proxy (decision D27).** With `ShareProxyAllowRecordings` on, the
  server shows its own session recordings (the screenshots it saves) in the proxy's web Recordings
  Viewer, read-only, to a viewer who logs on with a Windows account in `ShareProxyRecordingsGroup`
  (empty = local Administrators). Only files named by the server's recordings index are read
  (`tvnserver-app/ProxyRecordings.*`). Both settings are on the Share Proxy tab.
- The server tells the proxy whether session recording is on, so the proxy can grey out servers
  without recordings.
- **Removed: video window detection** (in the 1.2.2 installers). The Video tab is gone from the settings window, with the
  window class names, screen areas and video recognition interval behind it (`VideoClasses`,
  `VideoRects`, `VideoRecognitionInterval`; existing registry values are ignored), the detection thread,
  the separate JPEG encoding of video areas and the viewer's "freeze video" message. Screen updates are
  all sent with the encoding the viewer chose.

## SecureVNC 1.2 (test build): Share Proxy support

The file and product versions are 1.2.0.0, and the installers are `securevnc-1.2-setup-32bit.msi` and
`securevnc-1.2-setup-64bit.msi`. They install `filesignatures.json` beside `SecureVNC.exe`. Installing
1.2 over 1.1 upgrades it in place. The matching proxy installer is
`SecureVNC-ShareProxy\installer\out\SecureVNCShareProxy-1.0.0.0-x64.msi`.

- **Share Proxy connector (off by default).** With `ShareProxyEnabled` and `ShareProxyHosts`
  (`host:port=SHA256;...`), the server keeps an outbound TLS 1.3 channel to each listed SecureVNC
  Share Proxy, pins the proxy's certificate, presents its own certificate for approval, and long-polls
  for session requests. Each accepted session gets its own outbound TLS connection. See
  `SecureVNC-ShareProxy\README.md` and the Share Proxy specification.
- **Proxied sessions.** The user logs on to the server (Windows account, or in application mode the
  VNC password with an empty user name); the server enforces the proxy's permissions too (control,
  file transfer, each clipboard direction) and names the user in the accept prompt.
- **File transfer rules for all transfers.** Only extensions in `FileTransferAllowedExtensions` may be
  uploaded, downloaded or renamed to; executables and scripts never. Uploads are staged, hashed,
  checked against `filesignatures.json` (beside the exe, or a newer copy in
  `%ProgramData%\SecureVNC`) and scanned by Windows Defender before they reach their destination; a
  read-only copy and a `<sha256>.log` are kept in `FileTransfers` (newest `FileTransfersRetentionMB`,
  default 2 GB). Resumed uploads are refused.
- **Share Proxy tab in the settings window.** Turns the connector on, lists the proxies one per line
  (`host:port=SHA-256`; the port defaults to 5700, the proxy's default server channel port, so it
  does not clash with this server's own web access on 5800), and sets the maximum sessions, file size,
  share session URL grace, control request timeout and multiple controllers. Entries are checked
  before saving. Opened from the running server, it also shows the connection status and share link.
- **Types... next to "Enable file transfers"** (Server tab) edits the allowed file types and the
  FileTransfers folder size.
- **Fixed: false "no TLS 1.3" warning during setup.** Windows Installer runs custom actions with a
  version-lie shim, so `RtlGetVersion` reported Windows Vista (build 6000) on Windows 11 and Windows
  Server 2025. `Environment::getWindowsBuild()` now also reads `CurrentBuildNumber` from the registry
  and uses the higher of the two.

## SecureVNC 1.1 (4 November 2026)

Fixes the three High findings left open by the
[1.0 security re-assessment](https://claude.ai/artifact/Sg6S1HGq43gBUdW4SZcKCW). The file and product
versions are 1.1.0.0, and the installers are `securevnc-1.1-setup-32bit.msi` and
`securevnc-1.1-setup-64bit.msi`. Installing 1.1 over 1.0 upgrades it in place.

- **Control pipe locked down (SBD-06, F-02).**
  - Who can use it: no longer Everyone. Only SYSTEM, Administrators and the
    server's own user, plus users logged on at the computer for the
    service's tray icon. Network logons are explicitly denied.
  - The pipe is created with `PIPE_REJECT_REMOTE_CLIENTS`, so other computers
    can't reach it over SMB.
  - GET_CONFIG never returns the password records; a "withheld" marker goes
    in their place. When the marker comes back in SET_CONFIG, the server
    keeps its stored records, so the tray's configuration window still
    works. Passwords changed or removed there still take effect.
  - The tray application's own pipe gets the same restriction.
- **`%ProgramData%\SecureVNC` no longer writable by users (SBD-11, F-03).**
  - The installer no longer grants Everyone Full Control and Change
    Permissions. SYSTEM and Administrators get full control, and Users can
    read.
  - At service start, the folder and its `log` folder are recreated as real
    directories if they are junctions. Their owner is reset to
    Administrators, and they get protected DACLs: users can read the
    parent, but not the logs.
  - Application-mode "logs for all users" now goes to the user's own folder,
    because users can no longer write to `%ProgramData%\SecureVNC`.
- **Encryption is mandatory (SBD-15, F-01; also SBD-08, F-06).**
  - The server always requires TLS. The "Require encrypted connections"
    setting (`RequireEncryption`) is gone; the Security tab states that every
    connection is encrypted. Web sessions are already inside HTTPS.
  - SecureVNC Viewer refuses any server that doesn't offer TLS, with no
    option to continue, and sends it nothing: no credentials and no
    identity. The plain IDENTITY tunnel is never used, so the viewer's user
    and computer names only travel inside TLS.
  - "Use passthrough authentication" is off by default. Existing per-user
    settings that had it turned on keep it.
- **SYSTEM keeps full control of `%ProgramData%\SecureVNC`.** The installer
  names the accounts through WiX's well-known-account properties
  (`WIX_ACCOUNT_LOCALSYSTEM`, `WIX_ACCOUNT_ADMINISTRATORS`,
  `WIX_ACCOUNT_USERS`), so the permissions apply on any Windows language.
  SYSTEM and Administrators get full control and Users read and execute;
  the service sets the same at start.

## SecureVNC 1.0 (4 November 2026)

The first release under the SecureVNC name. It lists everything changed from
the baseline in this round of work (30 October to 4 November 2026), newest
first. Earlier changes from the 2.9.0 development builds (Windows logon, long
passwords, TLS, web access, session recording and others) are summarised in
the readme.

- **Version.** The file and product versions are 1.0.0.0. The installers are
  `securevnc-1.0-setup-32bit.msi` and `securevnc-1.0-setup-64bit.msi`.
- **Upgrading.** SecureVNC has its own installer identity. Installing it
  removes any TightVNC installation, including the 2.9.x development builds,
  whatever its version. On first start it takes over their settings, known
  hosts and certificates.

### Breaking changes and upgrade notes

- **TLS versions depend on Windows.** SChannel supports TLS 1.3 from Windows 11
  and Windows Server 2022 (build 20348 and later).
  - Viewer connections use TLS 1.3 on those versions and fall back to TLS 1.2
    with an older peer, with a warning. On older Windows they use TLS 1.2.
  - Web access uses TLS 1.3 only, so it does not start on a server running
    older Windows.
- **File transfer is off by default**, in both the server and the installer
  (`VALUE_OF_ENABLEFILETRANSFERS` now defaults to 0). Existing settings are
  kept.
- **Passwords need at least 16 characters.** Server passwords of 8 characters
  or fewer saved by older versions are now treated as no password at all, so
  classic VNC password logon (DES, at most 8 characters) is effectively gone.
  Passwords of 9 to 15 characters can't be told apart in the stored form, so
  they keep working until someone changes them.
- **No shared default password.** The fixed default "ServerConfigDefaultPassword"
  is gone. A new configuration gets a random 48-character password that nobody
  knows.
- **Firewall rules have changed.** The server's firewall rule now opens one TCP port
  instead of the whole program. It is a new component, so upgrades replace the
  old rule.
- **No compatibility with TightVNC.** SecureVNC Viewer and SecureVNC Server
  connect only to each other (and the web viewer to its server).
  - TightVNC and other VNC viewers are refused by the server.
  - SecureVNC Viewer refuses TightVNC and other VNC servers.
- **New program and service names.** The programs are `SecureVNC.exe` (the
  server), `SecureVNCViewer.exe` and `SecureVNCRecordings.exe`, and the
  service is `SecureVNC`. Scripts that call the old names need updating.

### 4 November 2026: SecureVNC 1.0

- **Own protocol: no compatibility with TightVNC.**
  - A connection now opens with SecureVNC's own version message
    (`SecureVNC 1`) instead of RFB's `RFB 003.008`, see
    `rfb/SecureVncProtocol.h`. After it the session works as before (RFB 3.8,
    Tight security, TLS).
  - The server disconnects a viewer that answers with an RFB version and logs
    "Refused a TightVNC or other VNC viewer".
  - SecureVNC Viewer refuses a server that opens with an RFB version: "This is
    not a SecureVNC server: it is TightVNC or other VNC software …".
  - The web viewer uses the new version message too.
- **Program, service, log and event names.**
  - `tvnserver.exe` is now `SecureVNC.exe`, `tvnviewer.exe` is
    `SecureVNCViewer.exe` and `tvnrecview.exe` is `SecureVNCRecordings.exe`.
  - The service is `SecureVNC` (display name "SecureVNC Server"), and the
    Application event log source is `SecureVNC`.
  - The logs are `SecureVNC.log` and `SecureVNCViewer.log`.
  - The autostart entry of the notification-area icon is "SecureVNC Control".
  - The optional INI file is `SecureVNC.ini` next to `SecureVNC.exe`.
  - The reset options also delete logs under the old names.
- **Version 1.0.** All version resources are 1.0.0.0. The installer has a new
  upgrade code, and an extra upgrade rule removes TightVNC (any version) when
  SecureVNC is installed.
- **Firewall profiles.** Both rules (TCP 5900 for viewers, TCP 5800 for the web
  viewer) now state explicitly that they apply to all three network profiles:
  Domain, Private and Public. The Windows Firewall extension already defaulted
  to all profiles. The remote-address scope is still the local subnet by
  default.

### 4 November 2026: renamed SecureVNC

- **New name: SecureVNC, a fork of TightVNC.** Program, window, dialog,
  service display, installer, Start-menu and web page names now say
  SecureVNC. The About boxes and the viewer's connection window say that
  SecureVNC is a fork of TightVNC by GlavSoft LLC under the GNU GPL, and that
  it is not made or supported by GlavSoft. "Visit the Web Site" became
  "TightVNC Web Site" (it opens the original project), and the "Commercial
  Licensing" buttons are hidden because GlavSoft's commercial licence doesn't
  cover the fork. File version resources and the MSI name the manufacturer as
  "SecureVNC". The GlavSoft copyright notices and GPL headers are unchanged.
- **New icon.** The quartered shield in green, blue, orange and purple with a
  green tick, inspired by the Windows Security shield, is used for the
  programs, the installer, the notification area (idle, connected with a gold
  rim, disabled in grey) and the About-box logos. The recordings viewer now
  has an icon too, and the web pages show the shield in the browser tab and
  next to the name. The icons are drawn by `docs/make_icons.py`.
- **New locations, carried over from TightVNC.**
  - Settings are kept in `HKCU`/`HKLM\Software\SecureVNC`. On the first start
    they are copied once from `Software\TightVNC`, including the viewer's known
    hosts. The service's key keeps its protected permissions.
  - Logs are written to `%APPDATA%\SecureVNC` and `%ProgramData%\SecureVNC\log`.
  - Own certificates are named "SecureVNC Server" and "SecureVNC Viewer".
    Existing "TightVNC …" self-signed certificates are reused and renamed, so
    their thumbprints, which viewers remember, don't change. Key containers
    created from now on start with `SecureVNC-`.
  - The reset options also clear the TightVNC settings and logs, so that the
    one-time copy can't bring them back.
  - New recordings start "SecureVNC session recording"; the recordings viewer
    reads both kinds.
- **Unchanged on purpose.**
  - The GPL notices and GlavSoft copyright lines.
  - The text that protects passwords saved in `.vnc` files, because it is part
    of their key.
  - At first this step also kept the executable names, the service name,
    TightVNC protocol compatibility and the installer's upgrade code. The 1.0
    step above changed all of them.

### 4 November 2026 (later)

- **Reset options.** `tvnserver.exe` and `tvnviewer.exe` take reset options:
  `-reset-settings`, `-reset-certificates`, `-reset-logs`, `-reset-all`,
  `-reset-recordings` (server only) and `-reset-knownhosts` (viewer only).
  `--` works as well as `-`, and `-silent` suppresses the report.
  - The report lists what was deleted, what wasn't there and what failed.
    The exit code is 0 for success, 1 if anything failed and 2 for invalid
    options.
  - The server always resets the current user's application-mode data. Run
    elevated (or as SYSTEM), it also resets the service's computer-wide data:
    HKLM settings, Local Computer certificates, `%ProgramData%\TightVNC` logs
    and the service's recordings folder.
  - It deletes only this program's own self-signed certificates and their
    private keys, never certificates issued by a certificate authority.
  - In recordings folders it deletes only the recorder's own files.
  - It leaves `tvnserver.ini` and saved `.vnc` files alone.
- **Uninstall resets.**
  - Removing the server deletes its settings, its own certificates and keys
    and its text logs, but keeps the recordings. This covers the computer-wide
    data and the uninstalling user's.
  - Removing the viewer deletes all of the uninstalling user's viewer data.
  - Upgrades don't reset anything.
  - Other users' per-user data is left in place.
- **CA certificates.**
  - The server now uses one certificate for both viewer sessions and web
    access, chosen in this order:
    1. the configured thumbprint;
    2. otherwise a **CA-issued computer certificate**, found automatically in
       Local Computer\Personal (the application also looks in Current
       User\Personal);
    3. otherwise the self-signed "TightVNC Server" certificate.
  - A CA-issued certificate is used only if it is issued by a certificate
    authority Windows trusts, is valid now, is for server authentication,
    names this computer (its DNS host name or full DNS name), allows digital
    signatures, and has a private key the server can use. Revocation is not
    checked.
  - If a configured certificate can't be used, viewer sessions fall back to the
    self-signed one and an error is logged. Web access stays off, as before.
  - On the Web Access tab the group is now "Server Certificate (viewer sessions
    and web access)". The "Automatic" choice shows which CA-issued certificate
    it found. The Security tab shows the certificate in use. The registry value
    keeps its name, `WebCertificateThumbprint`.
  - Saved credentials stay sealed with the self-signed key, so renewing the CA
    certificate doesn't invalidate saved `.vnc` files.
- **Fix: CA-issued certificates were deleted.** The server deleted any
  certificate named "TightVNC Server" that it considered outdated, including a
  CA-issued one with that friendly name. It now only uses and replaces its own
  self-signed certificates.

### 4 November 2026

- **TLS 1.2 fallback for viewer connections.** This replaces 3 November's
  TLS 1.3-only rule for viewer connections; web access stays TLS 1.3 only.
  - Both executables detect the Windows build with `RtlGetVersion` (new
    `Environment::isTls13Supported()` and `Environment::getWindowsBuild()`).
  - Windows 11, Windows Server 2022 and later offer TLS 1.3 and TLS 1.2, and
    use TLS 1.3 whenever the other side supports it. Older Windows uses
    TLS 1.2, with the credentials structure it supports.
  - **Viewer:** when a Windows 11 viewer has to fall back to TLS 1.2 because the
    server's Windows is older, it warns first ("Server … does not support
    TLS 1.3 … Continue with TLS 1.2?", default No). On older Windows the viewer
    logs that it uses TLS 1.2.
  - **Server:** it accepts TLS 1.2 viewers and logs a warning for each one.
  - **Web access** keeps TLS 1.3 only (`TlsChannel::TLS13_ONLY`). On older
    Windows it doesn't start, and the log says why.
- **Installer warning.** On Windows versions without TLS 1.3, installing shows a
  warning (in silent installs it is written to the log), and the installation
  goes on. The warning says that the TightVNC Viewer on that computer only
  supports TLS 1.2, and recommends that clients use the web viewer because it
  still supports TLS 1.3. It also says that the server's web access will not
  start there.

### 3 November 2026

- **Web viewer file transfer.**
  - A new "File transfer" toolbar button lets you browse the remote computer's
    folders, upload one file to the open folder, or download one file. There is
    no multi-select, no folder transfers, and only one transfer at a time.
  - Transfers show their progress and can be cancelled; a cancelled upload
    leaves no partial file behind.
  - Replacing an existing file asks first.
  - The button is disabled, with the tooltip "File transfer is not allowed by
    the server", when the server doesn't offer file transfer: when it is turned
    off, and always for view-only and shared sessions.
  - The web viewer now negotiates Tight security (no tunnel, no second logon)
    so the server can announce file transfer. It uses the same server-side file
    transfer code as `tvnviewer`, including running as the logged-on user when
    the server runs as a service.
- **TLS 1.3.**
  - `network/TlsChannel` uses `SCH_CREDENTIALS` with every protocol except TLS
    1.3 disabled, for both the server and the client side.
  - It handles TLS 1.3 post-handshake messages (session tickets, key updates).
  - Logs now say "TLS 1.3".
  - When the other computer has no TLS 1.3, the error message says so.
- **File transfer off by default** (see above).
- **Firewall.**
  - The server rule allows TCP 5900 only, or `VALUE_OF_RFBPORT` if it is set.
  - A separate "TightVNC Web Access" rule allows TCP 5800 only, or
    `VALUE_OF_HTTPPORT` if it is set.
  - Both rules are limited to the local subnet by default.
  - New installer options: `WEB_ADD_FIREWALL_EXCEPTION` (default 1; set it to 0
    to leave the web rule out) and `WEB_FIREWALL_SCOPE` (default `LocalSubnet`).
    The web rule is added only together with the server rule.
- **Log fix.** Web sessions no longer log "The connection is not encrypted":
  they are already encrypted by HTTPS.
- **Readme.** Added a software bill of materials (SBOM) and the installer
  firewall options, and corrected the outdated default-password line.

### 2 November 2026

- **"No clipboard" server option.**
  - It is on the Server tab as registry value `NoClipboard`, off by default.
  - When it is on, no clipboard text passes between the server and any viewer,
    including web viewers, in either direction.
  - It takes effect for viewers already connected.
- **Password rules.**
  - Server passwords must have 16 to 48 characters.
  - Passwords set while installing (MSI properties, the set-passwords dialog)
    or from the command line must also be complex: letters, digits and symbols.
    A weak installer password now fails the installation; before, it was
    silently ignored.
- **Random default password.** The default primary password is a random
  48-character password with letters, digits and symbols, made for each new
  configuration.

### 1 November 2026

- **Reports.** A SOC 2 readiness assessment and a Secure by Design assessment
  (ASD's ACSC, thirteen principles) of the default installation, as separate
  documents. No code changes.
- **Logon rules.**
  - "Require VNC authentication" is now "Allow VNC password (not recommended)".
  - Viewers are refused when no logon method is enabled, rather than let in
    without credentials.
  - Blank or empty stored VNC passwords are never accepted.
- **Administration defaults.** New viewers are added and old ones kept: "Always
  treat connections as shared" is on and "Disconnect existing clients" is off.
- **Settings window.** It is wider, and the unused "Connect to RDP session"
  checkbox is hidden.
- **Saved credentials (v3).**
  - The new viewer command and toolbar button "Save session as .vnc file with
    credentials" asks for the logon, checks it on the server, and saves a
    credentials blob in the `.vnc` file.
  - The server seals the blob (AES-GCM, key wrapped with RSA-OAEP to the
    server certificate) and ties it to the viewer computer's MachineGuid and
    to the IP address the server saw. It refuses the blob from any other
    computer or IP address.
  - The plain "Save session" never asks for credentials.
- **RSA 4096.** Self-signed server and viewer certificates are RSA 4096. Smaller
  ones are replaced, the same way expired ones are.
- **Windows sessions.**
  - By default the server shows the session that is active when the first
    viewer connects. With no active session it shows the console.
  - The viewer has a "Windows sessions…" menu item and toolbar button that list
    the sessions and switch between them.
  - New viewer options: `console` connects to the console session, and
    `followactive` follows whichever session becomes active. Both are on the
    command line, in `.vnc` files and in the Options dialog.

### 31 October 2026

- **Share session.**
  - `tvnviewer` and the web viewer have a "Share session" button that gives a
    view-only web link, with no logon.
  - Each link uses its own random 256-bit token and lasts only as long as the
    session it shows. It is revoked when that session ends or sharing stops.
  - The setting `AllowSessionSharing` (Web Access tab, default on) controls
    sharing.

### 30 October 2026

- **Service log location.** The service now logs to `%ProgramData%\TightVNC\log`
  (it used to be the SYSTEM profile). The folder gets a protected
  SYSTEM/Administrators-only ACL.
- **Viewer identity.** The viewer reports its Windows user and computer name
  through new Tight tunnel options (`TLSIDENT` after TLS, `IDENTITY` without
  it). The server logs them as "remote user X, computer Y". This is
  self-reported, for the record only, and never used to grant access.
