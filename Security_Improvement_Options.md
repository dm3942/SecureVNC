I found no direct way around the logon in either interface. The real gaps are weak defences against password guessing and logons that keep working for too long. I read the logon, session and WebSocket code of both web interfaces but didn't test them live, and I changed nothing.

**What's already solid**

- **Cookies:** the logon cookies can't be read by page scripts, are only sent over HTTPS, and aren't sent with requests started by another site.
- **Request forgery:** the proxy's connect request needs a secret token from the page.
- **WebSocket:** both check that the request comes from their own page. The proxy also needs a one-time token tied to the logon.
- **TLS:** both use TLS 1.3 only by default.
- **Browser protections:** both set strict security headers, so the pages can't be framed or load outside scripts.
- **Proxy return link:** only addresses on the proxy itself are accepted after logon.
- **Proxy server links:** an unknown link and a link you can't use look the same, so nobody can probe for servers.
- **Failed logons:** both add a fixed delay after a wrong password.

**High priority**

1. **No second factor.** Both pages on 443 accept just a Windows password. One phished or reused password gives remote control.
    - Fix: add a one-time code from an app (TOTP) or a security key on the proxy, at least for admins and control mode.
    - Or require client certificates on the proxy's port 443.
2. **The server can be logged on with only the VNC password.** You leave the user name empty and type the shared VNC password (`WebClient.cpp:552-585`). Nobody knows who logged on, and one leaked password works for everyone.
    - Fix: add a setting "Web Access: Windows accounts only", turned on by default.
3. **Brute-force limits can be got around.**
    - The server limits failed logons per address only (doubling wait times, `RfbClientManager.cpp:371`). Many addresses can keep guessing.
    - By default, full control is given to local Administrators. Windows never locks out the built-in Administrator account, so guessing against it never stops.
    - Fix: refuse the built-in Administrator account on Web Access, and default to a dedicated group.
    - Fix: also limit failed logons per account, across all addresses.
4. **The server's "Share session" links need no logon.** Anyone who has the URL can watch for as long as the session lasts, with any number of viewers. A link pasted into chat or left in browser history is enough. The proxy's invites are safer, because the viewer must still log on and have access to that server.
    - Fix: make links expire if they aren't used within a few minutes.
    - Fix: cap the number of viewers, or make the link single-use.
    - Fix: tell the session's user when someone starts watching.

**Medium priority**

1. **Logons outlive changes to the account.**
    - The proxy remembers the user's groups from logon time for up to 8 hours. Removing someone from the group, disabling the account or changing its password doesn't end their logon.
    - The server's Web Access logon also lasts 8 hours and never times out when idle. The proxy's ends after 30 minutes idle.
    - Fix: check group membership again on every connect.
    - Fix: add an idle timeout to the server.
    - Fix: add an admin action that ends a user's logons.
2. **The proxy counts failed logons by the name as typed** (`LogonSessions.cs:68-80`).
    - `bob`, `DOMAIN\bob` and `bob@domain` count separately, which gives about three times the guesses.
    - Anyone who knows a user name can also lock that person out for 15 minutes.
    - The record of failed logons grows with every new name tried, so a flood of random names can use up memory.
    - Fix: normalise the name before counting.
    - Fix: limit how many names are recorded.
    - Fix: also block by address (that part already exists).
3. **The proxy admin site listens on every network interface** (`Program.cs:87`). If the router forwards that port, it's on the internet with password-only logon.
    - Fix: let admins limit it to the LAN, by allowed address ranges or by listening on one interface only.
4. **Certificates.** If the proxy uses a self-signed certificate, users learn to click through browser warnings, and that's exactly how someone in the middle steals passwords.
    - Fix: use a publicly trusted certificate on the internet-facing port.

**Low priority**

- **Server logon and logout forms:** they have no request-forgery token. Another site could log a visitor on as the attacker's account; the harm is small.
- **Proxy content policy:** it allows WebSocket connections to any host (`connect-src 'self' wss:`). It should allow only the proxy's own host, as the server's policy already does.
- **Server failed-logon blocks:** a successful logon from an address clears its block. Behind a shared NAT, a real user's logon resets an attacker's wait.

If you only do three things, I'd do the second factor on the proxy (1), the per-account limits plus refusing the built-in Administrator (3), and expiring share links (4).
