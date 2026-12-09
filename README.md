# appcheck

**Find out, in one run, whether a legacy certificate-protected web app can be read by an AI agent acting as you, and exactly what to ask the app owner for if it can't.**

Built for the unglamorous job of putting an LLM chat (LibreChat, Claude Desktop-style tools, MCP servers) in front of internal apps you don't control: apps gated by a personal PKI certificate or smartcard, SAML or OIDC single sign-on, Windows login, or some mix of all three. Instead of poking each app with a browser and a hand-rolled `curl`, list the apps and let `appcheck` classify them.

```text
name     verdict              cert                     signin                                   cors
records  READY                required at TLS          direct                                   allowed (incl. X-Acting-Via header)
cm9      READY_NEEDS_MAPPING  required at TLS          direct                                   allowed (incl. X-Acting-Via header)
nocors   NEEDS_CORS           required at TLS          direct                                   not allowed (no Access-Control-Allow-Origin)
saml     SESSION_APP          required at TLS          SAML redirect to idp.internal.test       allowed (incl. X-Acting-Via header)
oidc     SESSION_APP          required at TLS          OIDC/OAuth redirect to sso.internal.test allowed (incl. X-Acting-Via header)
kerb     WINDOWS_LOGIN        required at TLS          Windows integrated login (Negotiate)     allowed (incl. X-Acting-Via header)
html     NOT_AN_API           required at TLS          direct                                   allowed (incl. X-Acting-Via header)
smlogin  LOGIN_PAGE           required at TLS          direct (SiteMinder sign-in page)         allowed (incl. X-Acting-Via header)
renego   CERT_RENEGOTIATION   not required at TLS      cert requested after connect: works on TLS 1.2, fails on TLS 1.3
plain    MIXED_CONTENT        no TLS (plain http)      direct                                   allowed for plain GETs only
```

<sub>Trimmed output from the RHEL 9 test run against simulated apps.</sub>

## What it tells you, per app

| Question | How it finds out |
|---|---|
| **Is a client certificate required?** | Connects once without your cert and once with it |
| **How does the app sign you in after TLS?** | Reads the response: direct, SAML / OIDC / ADFS redirect, its own login page plus session cookie, or Windows login (Kerberos/NTLM). Names the SSO product: SiteMinder, WebSEAL, F5, PingAccess, ADFS, Entra ID, Shibboleth |
| **Does it ask for the certificate only on some paths?** | Spots IIS-style 403.7 renegotiation and retries on TLS 1.2 to prove it |
| **Does Windows login work for you?** | Tries your own logon (PowerShell) or Kerberos ticket (`curl --negotiate` on RHEL, after `kinit`) |
| **Will it let your chat site read it (CORS)?** | Sends a real preflight and GET carrying your chat site's `Origin` |
| **What does the data look like?** | Finds the result list and guesses the id and title fields, e.g. Content Manager's `Results` / `Uri` / `RecordTitle.Value`. Recognises XML/SOAP and PDF, IE-mode pages, SignalR apps and sign-in pages |
| **What now?** | A verdict, the exact request to send the app owner, and a draft `apps.yaml` entry |

## Pick your platform

| You're on | Use | Your certificate comes from |
|---|---|---|
| Windows (PowerShell 5.1 or 7) | [`appcheck.ps1`](appcheck.ps1) | Windows certificate store, smartcard included |
| RHEL 8 / 9 (or most Linux) | [`appcheck.sh`](appcheck.sh) | A `.p12` / `.pfx` file, or a PEM cert and key |
| Git Bash on Windows | [`appcheck.sh --thumbprint`](appcheck.sh) | Windows certificate store, via Git's bundled curl |
| Any machine with Chrome | [`appcheck.html`](appcheck.html) | The browser itself |

No installs, no admin rights. Every request is a `GET` or `OPTIONS`; nothing that changes data is ever sent. Your certificate and password stay on your machine, and the reports contain no secrets.

## Quick start

Put your apps in a text file, one per line. Read-only URLs work best: a search API or a "get one record" API.

```text
# apps.txt: name  url
records   https://records.example.com/api/search?q=test
cm        https://cm.example.com/ServiceAPI/Record?q=anyWord:test&format=json
```

> **Finding an app's API:** open the app, press F12, go to **Network → Fetch/XHR**, run a search in the app, and copy the request URL.

### Windows (PowerShell)

```powershell
powershell -ExecutionPolicy Bypass -File .\appcheck.ps1 -LibreChatOrigin https://chat.example.com -UrlFile .\apps.txt
```

With several certificates it lists them; re-run with `-Thumbprint <thumbprint>`. If script execution is blocked by policy, check with your security team before working around it.

### RHEL

```bash
chmod +x appcheck.sh
./appcheck.sh --origin https://chat.example.com --file apps.txt --cert ~/me.p12 --pass
./appcheck.sh --origin https://chat.example.com --file apps.txt --cert me.crt --key me.key   # PEM pair
```

`--pass` prompts for the password, so it never appears on the command line or in the process list. If the apps use an internal CA your machine doesn't trust, add `--cacert ca.pem`, or install it properly: copy it to `/etc/pki/ca-trust/source/anchors/` and run `update-ca-trust`. Python (always on full RHEL) enables the data-shape column; without it, everything else still works.

### Git Bash on Windows

```bash
./appcheck.sh --list-certs                                        # find your thumbprint
./appcheck.sh --origin https://chat.example.com --file apps.txt --thumbprint <thumbprint>
```

This switches Git's bundled curl to Windows' own TLS (schannel), so it uses the same certificates, smartcards and trusted CAs as Edge and Chrome. If a revocation check fails because the CRL server is unreachable, add `--no-revoke`.

### In the browser

Open `appcheck.html` in Chrome, paste the list, and click **Run checks**. It catches what only a real browser shows: a certificate picker or PIN prompt, and cookies the browser withholds. Opened from a file, every app will look CORS-blocked because the page isn't at your chat site's address; host it on the chat server for the true picture, or use the scripts for CORS.

![The browser checker's results table](docs/browser-check.png)

## Verdicts

| Verdict | Meaning | What to do |
|---|---|---|
| `READY` | Works through a browser relay as it is | Add it |
| `READY_NEEDS_MAPPING` | Works, but the data has an unusual shape, or is XML or PDF | Map its list, id and title fields (shown in the output) |
| `NEEDS_CORS` | Your cert works, but the app won't let your chat site read it | Ask the owner for the two CORS headers printed in the output, or use the broker extension |
| `MIXED_CONTENT` | Plain `http://` app, `https://` chat site: browsers block it | Use the broker extension, or ask for https |
| `SESSION_APP` | A login step (SAML, OIDC, login page) and then a session cookie | The broker extension renews the sign-in in a background tab; also try the app's API URL, which sometimes accepts the cert directly |
| `LOGIN_PAGE` | Shows a sign-in page (named, e.g. SiteMinder) even with your cert | As `SESSION_APP` |
| `WINDOWS_LOGIN` / `NEEDS_LOGIN` | Kerberos/NTLM or another extra login | Works when the address is in the browser's integrated-auth allowlist (Local Intranet zone / `AuthServerAllowlist`); the output says whether your own logon worked |
| `CERT_RENEGOTIATION` | The cert is requested only on some paths, after connecting; TLS 1.3 browsers can't do that | Ask the owner to require the cert at connection start (IIS: `clientcertnegotiation=enable`) |
| `RATE_LIMITED` | 429 or 503 | Check again later; the broker retries once by itself |
| `LEGACY_IE` | An IE-mode / ActiveX page | Look for a newer API; the page can't be read as data |
| `LIVE_CONNECTION` | Data arrives over WebSockets / SignalR | Needs a dedicated adapter; look for a REST endpoint too |
| `NOT_AN_API` | The URL is a web page, not data | Find the JSON API the page calls (F12 → Network), or map the HTML with CSS selectors |
| `NOT_AUTHORISED` | Your cert is accepted but not allowed this URL | Try a URL you can open in the browser |
| `UNREACHABLE` / `CERT_OR_TLS_FAILED` | Could not connect | Check the URL, the network, and that the right cert is selected |
| `CERT_NOT_LOADED` (`.sh`) | curl couldn't open your cert or key | Wrong password (use `--pass`), wrong file, or PEM without `--key` |
| `READY_CHECK_SHAPE` (`.sh`) | Works, but no Python to inspect the data | Install `python3` or use `appcheck.ps1` |

Each run saves a report (JSON or TSV plus Markdown) and an `apps.draft-*.yaml` to `appcheck-results/`.

## Why these checks

A browser-relay design lets an agent act as a person by having *their own browser* make the request: the app sees their real certificate and applies their real entitlements, with no shared service account. That only works when three things line up:

1. **The certificate is checked on every request.** Apps that check it once and then rely on a session cookie break, because browsers often withhold cookies from background cross-site requests.
2. **The app lets the chat site read its responses (CORS).** Usually a one-line config change for the owner, and the only thing worth asking them for.
3. **The data comes back as JSON** in a shape the relay can map.

`appcheck` tests exactly those three things, plus the sign-in method, so you know which apps work today, which need a small favour from their owner, and which need a different approach entirely.

The `X-Acting-Via` header in the checks is the marker the relay adds so app logs can tell agent reads from direct ones; it forces a CORS preflight, so the checks test for it. Change it with `-ExtraHeader` / `--header`.

## Tested

| Component | Tested on |
|---|---|
| `appcheck.sh` | RHEL 8.10, RHEL 9.9, minimal RHEL 9 without Python (Red Hat UBI images) |
| `appcheck.ps1` | PowerShell 7 on Linux |
| `appcheck.html` | Chromium with a client certificate in its store |

All three were run against 21 simulated apps covering every verdict: certificate-per-request APIs, a Content Manager-style API, no-CORS and partial-CORS apps, SAML, OIDC, session-cookie, Windows-login (fake and real Kerberos), HTML-only, SOAP, PDF, rate-limited, IE-mode, SignalR, SiteMinder, IIS renegotiation, optional-cert and plain-http apps. The RHEL Kerberos check was run with a real ticket from an MIT KDC.

**Not yet tested:** Windows PowerShell 5.1, the Windows certificate store and smartcard PIN prompts, and Git Bash on real Windows. Reports from real environments are very welcome.

> **Line endings:** `appcheck.sh` must keep Unix line endings. `.gitattributes` enforces this on clone; if you edit it in Notepad and see `$'\r': command not found`, run `dos2unix appcheck.sh`.
