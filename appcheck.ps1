<#
.SYNOPSIS
  Read-only compatibility probe: can the identity broker reach these apps as you?

.DESCRIPTION
  For each URL it makes a few GET / OPTIONS requests (never POST, PUT or DELETE):
    1. without a client certificate   -> is a cert required at the TLS layer?
    2. with your certificate          -> how does the app sign you in after TLS?
                                         (direct, SAML, OIDC, login page + session cookie, Windows login)
    3. a CORS preflight as LibreChat  -> will the app let the LibreChat page read it?
    4. a GET carrying LibreChat's Origin
  and, only when the answer calls for it, a TLS 1.2 retry (certificate renegotiation) and a
  Windows-login attempt with your own logon (Kerberos/NTLM apps).
  It then gives a verdict per app, what to ask for, and a draft apps.yaml entry.

  Use read-only URLs only (a search or "get record" API URL is ideal).
  Works on Windows PowerShell 5.1 and PowerShell 7. No install or admin rights needed.

.EXAMPLE
  .\appcheck.ps1 -LibreChatOrigin https://chat.example.com -UrlFile .\apps.txt

  apps.txt holds one app per line:  name  url     (lines starting with # are ignored)
    records   https://records.example.com/api/search?q=test
    cm9       https://cm.example.com/ServiceAPI/Record?q=anyWord:test&format=json

.EXAMPLE
  .\appcheck.ps1 -LibreChatOrigin https://chat.example.com -Url https://claims.example.com/v1/documents:search?term=test -Thumbprint 0123ABCD...
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$LibreChatOrigin,
  [string[]]$Url,
  [string]$UrlFile,
  [string]$Thumbprint,                 # pick a specific cert from Cert:\CurrentUser\My
  [string]$PfxPath,                    # testing only: use a .pfx/.p12 file instead of the Windows store
  [string]$PfxPassword,
  [string]$ExtraHeader = "X-Acting-Via", # header the broker's relay adds (forces a CORS preflight)
  [int]$TimeoutSec = 20,
  [string]$OutDir = ".\appcheck-results"
)

$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Net.Http
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch {}
$LibreChatOrigin = $LibreChatOrigin.TrimEnd("/")

# ---------------------------------------------------------------- inputs
$targets = @()
if ($UrlFile) {
  foreach ($line in Get-Content -LiteralPath $UrlFile) {
    $t = $line.Trim()
    if (-not $t -or $t.StartsWith("#")) { continue }
    $parts = $t -split "\s+", 2
    if ($parts.Count -eq 2 -and $parts[1] -match "^https?://") { $targets += [pscustomobject]@{ Name = $parts[0]; Url = $parts[1] } }
    else { $targets += [pscustomobject]@{ Name = ""; Url = $parts[0] } }
  }
}
foreach ($u in $Url) { $targets += [pscustomobject]@{ Name = ""; Url = $u } }
if (-not $targets) { throw "Give -Url or -UrlFile." }
foreach ($t in $targets) { if (-not $t.Name) { $t.Name = ([Uri]$t.Url).Host.Split(".")[0] } }

# ---------------------------------------------------------------- certificate
function Get-ClientCert {
  if ($PfxPath) {
    $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::Exportable
    return New-Object Security.Cryptography.X509Certificates.X509Certificate2((Resolve-Path $PfxPath).Path, $PfxPassword, $flags)
  }
  if ($Thumbprint) { return Get-Item -LiteralPath ("Cert:\CurrentUser\My\" + ($Thumbprint -replace "\s", "")) }
  $now = Get-Date
  $c = @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {
      $_.HasPrivateKey -and $_.NotAfter -gt $now -and (
        -not $_.EnhancedKeyUsageList -or $_.EnhancedKeyUsageList.Count -eq 0 -or
        ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq "1.3.6.1.5.5.7.3.2" }))
    })
  if ($c.Count -eq 1) { return $c[0] }
  if ($c.Count -eq 0) { throw "No client-auth certificate with a private key in Cert:\CurrentUser\My. Is your smartcard inserted?" }
  Write-Host "Several client certificates found. Re-run with -Thumbprint <one of these>:`n"
  $c | Format-Table @{n = "Thumbprint"; e = { $_.Thumbprint } }, @{n = "Subject"; e = { $_.Subject } }, @{n = "Issuer"; e = { $_.Issuer } }, NotAfter -AutoSize | Out-Host
  exit 2
}
$cert = Get-ClientCert
Write-Host "Using certificate: $($cert.Subject)  (issuer: $($cert.Issuer), expires $($cert.NotAfter.ToString('yyyy-MM-dd')))"
Write-Host "Testing as LibreChat origin: $LibreChatOrigin`n"

# ---------------------------------------------------------------- HTTP
function New-Client([bool]$withCert, [string]$mode = "") {
  $h = New-Object System.Net.Http.HttpClientHandler
  $h.AllowAutoRedirect = $false
  $h.UseCookies = $false
  if ($mode -eq "tls12") { try { $h.SslProtocols = [Security.Authentication.SslProtocols]::Tls12 } catch {} }
  if ($mode -eq "windows") { $h.UseDefaultCredentials = $true }
  if ($withCert) {
    $h.ClientCertificateOptions = [System.Net.Http.ClientCertificateOption]::Manual
    [void]$h.ClientCertificates.Add($cert)
  }
  $c = New-Object System.Net.Http.HttpClient($h)
  $c.Timeout = [TimeSpan]::FromSeconds($TimeoutSec)
  return $c
}
$noCertClient = New-Client $false
$certClient = New-Client $true
$tls12Client = New-Client $true "tls12"
$winClient = New-Client $false "windows"

# Name the single sign-on product from a URL, headers or page (same fingerprints as the broker).
function Get-Gateway([string]$t) {
  if ($t -match "siteminderagent|SMSESSION|login\.fcc") { return "SiteMinder" }
  if ($t -match "pkmslogin|PD-S-SESSION-ID|webseal") { return "IBM WebSEAL" }
  if ($t -match "my\.policy|MRHSession|F5_ST|/vdesk/") { return "F5 access gateway" }
  if ($t -match "pingaccess|/pa/oidc|PA\.[A-Za-z]+=") { return "PingAccess" }
  if ($t -match "/adfs/ls|wa=wsignin|wsfed") { return "ADFS" }
  if ($t -match "login\.microsoftonline\.com|login\.windows\.net") { return "Microsoft Entra ID" }
  if ($t -match "Shibboleth\.sso|/idp/profile/SAML2") { return "Shibboleth" }
  if ($t -match "SAMLRequest|SAMLResponse|/saml2?/") { return "SAML" }
  if ($t -match "response_type=|/protocol/openid-connect/|/oauth2?/authorize") { return "OIDC/OAuth" }
  return ""
}

function Get-Inner([Exception]$e) { while ($e.InnerException) { $e = $e.InnerException }; return $e.Message }

function Invoke-Probe($client, [string]$method, [string]$url, [hashtable]$headers) {
  $req = New-Object System.Net.Http.HttpRequestMessage((New-Object System.Net.Http.HttpMethod($method)), $url)
  [void]$req.Headers.TryAddWithoutValidation("Accept", "application/json, text/html;q=0.8, */*;q=0.5")
  [void]$req.Headers.TryAddWithoutValidation("User-Agent", "appcheck/1.0 (read-only compatibility probe)")
  if ($headers) { foreach ($k in $headers.Keys) { [void]$req.Headers.TryAddWithoutValidation($k, [string]$headers[$k]) } }
  try {
    $res = $client.SendAsync($req).GetAwaiter().GetResult()
  } catch {
    return [pscustomobject]@{ Ok = $false; Status = 0; Error = (Get-Inner $_.Exception); H = @{}; Body = "" }
  }
  $h = @{}
  foreach ($kv in @($res.Headers) + @($res.Content.Headers)) { $h[$kv.Key.ToLower()] = ($kv.Value -join ", ") }
  $setCookies = @()
  $sc = $null
  if ($res.Headers.TryGetValues("Set-Cookie", [ref]$sc)) { $setCookies = @($sc) }
  $body = ""
  if ($method -eq "GET") {
    $body = $res.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    if ($body.Length -gt 400000) { $body = $body.Substring(0, 400000) }
  }
  return [pscustomobject]@{ Ok = $true; Status = [int]$res.StatusCode; Error = ""; H = $h; Body = $body; SetCookies = $setCookies }
}

# ---------------------------------------------------------------- JSON shape
function Get-Props($o) { if ($o -is [System.Management.Automation.PSCustomObject]) { return @($o.PSObject.Properties) } return @() }

function Find-List($node, [string]$path, [int]$depth) {
  if ($node -is [array]) {
    $objs = @($node | Where-Object { $_ -is [System.Management.Automation.PSCustomObject] })
    if ($objs.Count -gt 0) { return [pscustomobject]@{ Path = $path; Items = $objs } }
    return $null
  }
  if ($depth -ge 3) { return $null }
  foreach ($p in (Get-Props $node)) {
    $sub = if ($path) { "$path.$($p.Name)" } else { $p.Name }
    $r = Find-List $p.Value $sub ($depth + 1)
    if ($r) { return $r }
  }
  return $null
}

function Get-FlatKeys($o) {
  $keys = @()
  foreach ($p in (Get-Props $o)) {
    $v = $p.Value
    if ($v -is [System.Management.Automation.PSCustomObject]) {
      foreach ($q in (Get-Props $v)) { if (-not ($q.Value -is [System.Management.Automation.PSCustomObject]) -and -not ($q.Value -is [array])) { $keys += "$($p.Name).$($q.Name)" } }
    } elseif (-not ($v -is [array])) { $keys += $p.Name }
  }
  return $keys
}

function Pick([string[]]$keys, [string[]]$patterns) {
  foreach ($pat in $patterns) { foreach ($k in $keys) { if ($k -match $pat) { return $k } } }
  return $null
}

function Get-Shape([string]$body, [string]$contentType) {
  if ($contentType -match "pdf") { return [pscustomobject]@{ Kind = "pdf"; Summary = "PDF document (the broker extracts its text)"; BrokerReady = $false } }
  $looksJson = ($contentType -match "json") -or ($body.TrimStart().StartsWith("{")) -or ($body.TrimStart().StartsWith("["))
  if (-not $looksJson) {
    if ($contentType -match "html" -or $body -match "<html") { return [pscustomobject]@{ Kind = "html"; Summary = "web page ($contentType)"; BrokerReady = $false } }
    if ($contentType -match "xml" -or $body.TrimStart().StartsWith("<")) { return [pscustomobject]@{ Kind = "xml"; Summary = "XML (the broker maps it with paths like Envelope.Body.Result)"; BrokerReady = $false } }
    $kind = if (-not $body) { "empty" } else { "other" }
    return [pscustomobject]@{ Kind = $kind; Summary = "not JSON ($contentType)"; BrokerReady = $false }
  }
  try { $json = $body | ConvertFrom-Json } catch { return [pscustomobject]@{ Kind = "badjson"; Summary = "JSON did not parse"; BrokerReady = $false } }
  $list = Find-List $json "" 0
  if (-not $list) {
    $keys = Get-FlatKeys $json
    return [pscustomobject]@{ Kind = "object"; Summary = "single object; keys: " + (($keys | Select-Object -First 12) -join ", "); BrokerReady = $false
      Id = (Pick $keys @("^id$", "^uri$", "^key$", "id$", "uri$")); Title = (Pick $keys @("^title$", "^name$", "title(\.value)?$", "name(\.value)?$", "^subject$")) }
  }
  $keys = Get-FlatKeys $list.Items[0]
  $id = Pick $keys @("^id$", "^uri$", "^key$", "^recordid$", "id$", "uri$", "number(\.value)?$")
  $title = Pick $keys @("^title$", "^name$", "title(\.value)?$", "name(\.value)?$", "^subject$", "^displayname$")
  $url = Pick $keys @("^url$", "^href$", "^link$", "url$", "^_links\.webui$")
  $snip = Pick $keys @("^snippet$", "^summary$", "^excerpt$", "^description$", "summary$", "description$")
  $listPath = if ($list.Path) { $list.Path } else { "(top-level array)" }
  # What the broker's pki-relay adapter reads today: results|items, with id|recordId and title|name.
  $ready = ($list.Path -in @("results", "items")) -and ($id -in @("id", "recordId")) -and ($title -in @("title", "name"))
  return [pscustomobject]@{ Kind = "list"; ListPath = $listPath; Count = $list.Items.Count; Id = $id; Title = $title; Url = $url; Snippet = $snip
    Summary = "list at '$listPath' ($($list.Items.Count) items); id=$id title=$title"; BrokerReady = $ready }
}

# ---------------------------------------------------------------- classify
function Test-App($t) {
  $u = [Uri]$t.Url
  $r = [ordered]@{ Name = $t.Name; Url = $t.Url }

  $a = Invoke-Probe $noCertClient "GET" $t.Url $null
  $b = Invoke-Probe $certClient "GET" $t.Url $null
  $pre = Invoke-Probe $certClient "OPTIONS" $t.Url @{ Origin = $LibreChatOrigin; "Access-Control-Request-Method" = "GET"; "Access-Control-Request-Headers" = $ExtraHeader.ToLower() }
  $c = Invoke-Probe $certClient "GET" $t.Url @{ Origin = $LibreChatOrigin }

  # 1) TLS / certificate
  if (-not $b.Ok) {
    $r.Cert = "connection failed even with your certificate: $($b.Error)"
    $tlsish = $b.Error -match "SSL|TLS|certificate|handshake|secure channel|Authentication failed|credentials"
    $r.Verdict = if ($tlsish) { "CERT_OR_TLS_FAILED" } else { "UNREACHABLE" }
    $r.Ask = if ($r.Verdict -eq "UNREACHABLE") { "Check the URL / network path from this machine." } else { "Check your cert is the one this app trusts, and that this machine trusts the app's server cert." }
    return [pscustomobject]$r
  }
  $r.Cert = if ($u.Scheme -eq "http") { "no TLS (plain http): a certificate can't be used" }
    elseif (-not $a.Ok) { "required at TLS (no cert = connection refused)" }
    elseif ($a.Status -eq $b.Status -and $a.Body -eq $b.Body) { "not required at TLS (same response without it)" }
    else { "optional at TLS (no cert -> $($a.Status), with cert -> $($b.Status); the responses differ)" }

  # 2) sign-in after TLS
  $loc = $b.H["location"]; $www = $b.H["www-authenticate"]; $ct = $b.H["content-type"]
  $r.Status = $b.Status
  $signin = "direct"
  if ($b.Status -ge 300 -and $b.Status -lt 400 -and $loc) {
    $abs = try { (New-Object Uri($u, $loc)).AbsoluteUri } catch { $loc }
    $lh = ([Uri]$abs).Host
    if ($abs -match "SAMLRequest|/saml|saml2") { $signin = "SAML redirect to $lh" }
    elseif ($abs -match "response_type=|/authorize|openid-connect|/oauth2?/") { $signin = "OIDC/OAuth redirect to $lh" }
    elseif ($abs -match "adfs|/ls/|wsfed|wa=wsignin") { $signin = "ADFS/WS-Fed redirect to $lh" }
    elseif ($lh -eq $u.Host) { $signin = "redirect to the app's own login page ($(([Uri]$abs).AbsolutePath))" }
    else { $signin = "redirect to $lh" }
  } elseif ($b.Status -eq 401 -and $www -match "Negotiate|NTLM") { $signin = "Windows integrated login ($www)" }
  elseif ($b.Status -eq 401 -and $www -match "Basic") { $signin = "HTTP Basic login" }
  elseif ($b.Status -eq 401) { $signin = "401 ($www)" }
  elseif ($b.Status -eq 403) { $signin = "403: cert accepted at TLS but not authorised for this URL" }
  $page = $b.Body
  $gw = Get-Gateway ("$loc " + ($b.SetCookies -join " ") + " $page")
  if ($signin -match "^(SAML|OIDC|ADFS|redirect to )" -and $gw) { $signin += " [$gw]" }
  if ($b.Status -eq 403 -and $page -match "403\.7|client certificate|certificate required") {
    $signin = "certificate requested after the connection opened (renegotiation)"
    $r12 = Invoke-Probe $tls12Client "GET" $t.Url $null
    if ($r12.Ok -and $r12.Status -ge 200 -and $r12.Status -lt 300) { $signin += ": works on TLS 1.2, fails on TLS 1.3" }
  }
  $r.SignIn = $signin
  $cookieNames = @($b.SetCookies | ForEach-Object { ($_ -split "=", 2)[0] }) -join ", "
  $r.SessionCookie = if ($cookieNames) { $cookieNames } else { "" }

  # 3) CORS as LibreChat
  $acao = $c.H["access-control-allow-origin"]; $acac = $c.H["access-control-allow-credentials"]
  $simpleOk = ($acao -eq $LibreChatOrigin) -and ($acac -eq "true")
  $pacao = $pre.H["access-control-allow-origin"]; $pacac = $pre.H["access-control-allow-credentials"]; $pacah = $pre.H["access-control-allow-headers"]
  $preOk = $pre.Ok -and $pre.Status -ge 200 -and $pre.Status -lt 300 -and ($pacao -eq $LibreChatOrigin) -and ($pacac -eq "true") -and ($pacah -and ($pacah.ToLower() -split "\s*,\s*") -contains $ExtraHeader.ToLower())
  if ($simpleOk -and $preOk) { $r.Cors = "allowed (incl. $ExtraHeader header)" }
  elseif ($simpleOk) { $r.Cors = "allowed for plain GETs only (preflight for $ExtraHeader refused)" }
  elseif ($acao -eq "*") { $r.Cors = "wildcard '*' (browsers refuse this with credentials)" }
  elseif ($acao) { $r.Cors = "allows a different origin: $acao" }
  else { $r.Cors = "not allowed (no Access-Control-Allow-Origin)" }

  # 4) data shape
  $shape = $null
  if ($b.Status -ge 200 -and $b.Status -lt 300) { $shape = Get-Shape $b.Body $ct; $r.Data = $shape.Summary } else { $r.Data = "" }
  $r.Shape = $shape

  # 5) verdict
  $direct = ($signin -eq "direct") -and $b.Status -ge 200 -and $b.Status -lt 300
  $mixed = ($LibreChatOrigin -like "https://*") -and ($u.Scheme -eq "http")
  $isHtml = $shape -and $shape.Kind -eq "html"
  if ($direct -and $isHtml -and $page -match "X-UA-Compatible[^>]+IE=(5|7|8|9|10|EmulateIE)|new\s+ActiveXObject|<object[^>]+classid=") {
    $r.Verdict = "LEGACY_IE"; $r.Ask = "An Internet Explorer-mode page (IE mode / ActiveX). Look for a newer API on the same server; the page itself can't be read as data."
  } elseif ($direct -and $isHtml -and $page -match "signalr|new\s+WebSocket\(|sockjs|stomp\.js" -and $page -notmatch "<table|<li") {
    $r.Verdict = "LIVE_CONNECTION"; $r.Ask = "Loads its data over WebSockets/SignalR, not plain requests. Needs a dedicated adapter; look for a REST endpoint too."
  } elseif ($direct -and $isHtml -and ($gw -or $page -match "<input[^>]+type=[`"']?password|j_security_check|SAMLRequest")) {
    $named = if ($gw) { " ($gw)" } else { "" }
    $r.Verdict = "LOGIN_PAGE"; $r.Ask = "Shows a sign-in page$named even with your certificate. The app needs its SSO session first: use the broker extension (it renews sign-in in a background tab), or find an API URL that accepts the certificate directly."
  } elseif ($direct -and $shape.Kind -in @("html", "other", "empty")) {
    $r.Verdict = "NOT_AN_API"; $r.Ask = "This URL returns a web page. Best: find the JSON API the page calls (F12 > Network > Fetch/XHR while you search). Otherwise the broker can read the page with CSS selectors (format: html, response.list: 'tr.result')."
  } elseif ($direct -and $mixed) {
    $r.Verdict = "MIXED_CONTENT"; $r.Ask = "Plain http:// app and LibreChat is https://: browsers block the page relay. Use the broker extension, or ask the owner for https."
  } elseif ($direct -and $simpleOk) {
    if ($shape.BrokerReady) { $r.Verdict = "READY" } else { $r.Verdict = "READY_NEEDS_MAPPING" }
    $r.Ask = if ($shape.BrokerReady) { "Nothing." } elseif ($shape.Kind -eq "pdf") { "Nothing from the owner. PDFs are read as text: use this URL pattern as the fetch path." } else { "Nothing from the owner. The broker needs a response mapping for this shape." }
    if (-not $preOk) { $r.Ask += " Drop the $ExtraHeader header in the relay, or ask the owner to allow it." }
  } elseif ($direct) {
    $r.Verdict = "NEEDS_CORS"
    $r.Ask = "Ask the owner to return 'Access-Control-Allow-Origin: $LibreChatOrigin' and 'Access-Control-Allow-Credentials: true' (and allow the $ExtraHeader header on OPTIONS)."
  } elseif ($b.Status -in @(429, 503)) {
    $r.Verdict = "RATE_LIMITED"; $r.Ask = "Busy or rate-limiting (HTTP $($b.Status), Retry-After: $($b.H['retry-after'])). Run the check again later; the broker retries once by itself."
  } elseif ($signin -match "Windows integrated") {
    $r.Verdict = "WINDOWS_LOGIN"
    $r.Ask = "Kerberos/NTLM. Works through the page relay when the address is in the browser's integrated-auth allowlist (Windows: Local Intranet zone; Chrome policy AuthServerAllowlist) and the app allows CORS; the extension avoids the CORS part."
    $w = Invoke-Probe $winClient "GET" $t.Url $null
    if ($w.Ok -and $w.Status -ge 200 -and $w.Status -lt 300) { $r.Ask += " Your Windows login works for it (HTTP $($w.Status))." }
    else { $r.Ask += " Your Windows login was not accepted (HTTP $($w.Status)); check the address is in the Local Intranet zone." }
  } elseif ($signin -match "^certificate requested") {
    $r.Verdict = "CERT_RENEGOTIATION"
    $r.Ask = "The server asks for the certificate only on some paths, by renegotiating. TLS 1.3 browsers can't do that. Ask the owner to require the certificate at connection start for the site (IIS: clientcertnegotiation=enable), or keep TLS 1.2 on it."
  } elseif ($signin -match "SAML|OIDC|ADFS|login page|redirect") {
    $r.Verdict = "SESSION_APP"
    $named = if ($gw) { " ($gw)" } else { "" }
    $r.Ask = "Uses a login flow$named then a session cookie. The broker extension handles it (renews sign-in in a background tab); the page relay can't follow the redirect. Also try the app's API URL: APIs sometimes accept the cert directly."
  } elseif ($signin -match "^403") {
    $r.Verdict = "NOT_AUTHORISED"; $r.Ask = "Try a URL you can open in the browser; this one is forbidden for your cert."
  } else {
    $r.Verdict = "UNKNOWN"; $r.Ask = "Unexpected response; see the JSON report."
  }
  return [pscustomobject]$r
}

# ---------------------------------------------------------------- run + report
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$results = @()
foreach ($t in $targets) {
  Write-Host ("Checking {0,-18} {1}" -f $t.Name, $t.Url)
  $results += Test-App $t
}

Write-Host ""
$results | Format-Table Name, Verdict, Cert, SignIn, Cors, Data -Wrap -AutoSize | Out-Host
foreach ($r in $results) { Write-Host ("{0,-18} {1,-20} {2}" -f $r.Name, $r.Verdict, $r.Ask) }

# draft apps.yaml for anything the page relay can reach
$y = @("# Draft generated by appcheck.ps1 $(Get-Date -Format s). Review before use.", "apps:")
foreach ($r in $results | Where-Object { $_.Verdict -in @("READY", "READY_NEEDS_MAPPING", "NEEDS_CORS", "MIXED_CONTENT") }) {
  $u = [Uri]$r.Url
  $base = $u.GetLeftPart([UriPartial]::Authority)
  $y += "  $($r.Name):"
  $y += "    strategy: pki-relay"
  $y += "    baseUrl: $base"
  $y += "    # tested URL: $($u.PathAndQuery)  -> replace the search term with {query}"
  $y += "    search: { path: `"$($u.PathAndQuery)`", method: GET }"
  $y += "    fetch: { path: `"TODO/{id}`", method: GET }"
  if ($r.Shape -and $r.Shape.Kind -eq "list") {
    $y += "    # response mapping (needed when not results/items + id/title):"
    $y += "    #   list: $($r.Shape.ListPath)   id: $($r.Shape.Id)   title: $($r.Shape.Title)   url: $($r.Shape.Url)   snippet: $($r.Shape.Snippet)"
  }
  if ($r.Verdict -eq "NEEDS_CORS") { $y += "    # BLOCKED until the owner allows $LibreChatOrigin (CORS), or use the extension: relay: extension" }
  if ($r.Verdict -eq "MIXED_CONTENT") { $y += "    relay: extension   # http:// app: only the extension can reach it from an https page" }
}
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$jsonPath = Join-Path $OutDir "appcheck-$stamp.json"
$yamlPath = Join-Path $OutDir "apps.draft-$stamp.yaml"
$results | Select-Object Name, Url, Verdict, Ask, Cert, Status, SignIn, SessionCookie, Cors, Data | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $jsonPath -Encoding UTF8
$y | Set-Content -LiteralPath $yamlPath -Encoding UTF8
Write-Host "`nSaved: $jsonPath"
Write-Host "Saved: $yamlPath"
Write-Host "No secrets are written to these files; the certificate never leaves this machine."
