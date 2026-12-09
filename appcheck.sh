#!/usr/bin/env bash
# appcheck.sh - read-only compatibility probe: can the identity broker reach these apps as you?
# Same checks and verdicts as appcheck.ps1. Runs on RHEL 8/9 and in Git Bash on Windows.
#
# For each URL it sends a few GET / OPTIONS requests (never POST, PUT or DELETE):
#   1. without a client certificate  -> is a cert required at the TLS layer?
#   2. with your certificate         -> how does the app sign you in after TLS?
#   3. a CORS preflight as LibreChat -> will the app let the LibreChat page read it?
#   4. a GET carrying LibreChat's Origin
#   plus, only when the answer calls for it: a TLS 1.2 retry (certificate renegotiation),
#   and a Kerberos attempt with your current ticket (Windows login apps).
#
# Usage:
#   RHEL, cert in a file:
#     ./appcheck.sh --origin https://chat.example.com --file apps.txt --cert ~/me.p12
#     ./appcheck.sh --origin ... --file apps.txt --cert me.crt --key me.key [--cacert internal-ca.pem]
#   Git Bash on Windows, cert (or smartcard) in the Windows store:
#     ./appcheck.sh --origin https://chat.example.com --file apps.txt --thumbprint 0123ABCD...
#     ./appcheck.sh --list-certs            # show your Windows certificates and thumbprints
#
# apps.txt: one app per line, "name url" or just "url"; lines starting with # are ignored.
#
# Options:
#   --origin URL       LibreChat address (required)
#   --file FILE        app list            --url URL   a single app (repeatable)
#   --cert FILE        .p12/.pfx, or PEM cert (then --key)          --key FILE
#   --pass             prompt for the .p12 / key password (never put it on the command line)
#   --cacert FILE      extra CA bundle if the app's server cert is from an internal CA not in the system store
#   --thumbprint TP    Windows only: use Cert:\CurrentUser\My\TP via Windows TLS (schannel)
#   --no-revoke        Windows only: skip certificate revocation checks (when the CRL server is unreachable)
#   --header NAME      extra header the broker relay sends (default X-Acting-Via)
#   --timeout SEC      per request (default 20)          --out DIR   results folder (default ./appcheck-results)
set -u

ORIGIN="" FILE="" CERT="" KEY="" CACERT="" THUMB="" NOREVOKE=0 ASKPASS=0 HDR="X-Acting-Via" TIMEOUT=20 OUT="./appcheck-results"
URLS=()
die() { echo "appcheck: $*" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --origin) ORIGIN="${2%/}"; shift 2 ;;
    --file) FILE="$2"; shift 2 ;;
    --url) URLS+=("$2"); shift 2 ;;
    --cert) CERT="$2"; shift 2 ;;
    --key) KEY="$2"; shift 2 ;;
    --pass) ASKPASS=1; shift ;;
    --cacert) CACERT="$2"; shift 2 ;;
    --thumbprint) THUMB="$(printf %s "$2" | tr -d ' :' | tr a-f A-F)"; shift 2 ;;
    --no-revoke) NOREVOKE=1; shift ;;
    --header) HDR="$2"; shift 2 ;;
    --timeout) TIMEOUT="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --list-certs)
      command -v powershell.exe >/dev/null || die "--list-certs needs Windows (Git Bash)."
      powershell.exe -NoProfile -Command "Get-ChildItem Cert:\\CurrentUser\\My | Where-Object HasPrivateKey | Format-Table Thumbprint, Subject, NotAfter -AutoSize"
      exit 0 ;;
    -h|--help) sed -n '2,32p' "$0"; exit 0 ;;
    *) die "unknown option $1 (see --help)" ;;
  esac
done
[ -n "$ORIGIN" ] || die "--origin is required (your LibreChat address)."
command -v curl >/dev/null || die "curl not found."
[ -n "$CERT" ] || [ -n "$THUMB" ] || die "give --cert FILE (RHEL) or --thumbprint TP (Git Bash on Windows)."

# ---------------------------------------------------------------- work area (removed on exit)
WORK="$(mktemp -d)" || die "mktemp failed"
chmod 700 "$WORK"
trap 'rm -rf "$WORK"' EXIT

# Certificate options go in a curl config file (mode 600), so a password never appears in the process list.
CFG="$WORK/cert.cfg"; : > "$CFG"; chmod 600 "$CFG"
NOCFG="$WORK/nocert.cfg"; : > "$NOCFG"
q() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }   # quote for a curl config value
if [ -n "$THUMB" ]; then
  export CURL_SSL_BACKEND=schannel                      # Git for Windows' curl: use Windows TLS + cert store
  printf 'cert = "CurrentUser\\\\MY\\\\%s"\n' "$THUMB" >> "$CFG"
  [ "$NOREVOKE" = 1 ] && printf 'ssl-no-revoke\n' | tee -a "$CFG" >> "$NOCFG"
else
  [ -r "$CERT" ] || die "cannot read $CERT"
  printf 'cert = "%s"\n' "$(q "$CERT")" >> "$CFG"
  case "${CERT,,}" in *.p12|*.pfx) printf 'cert-type = "P12"\n' >> "$CFG" ;; esac
  [ -n "$KEY" ] && printf 'key = "%s"\n' "$(q "$KEY")" >> "$CFG"
  if [ "$ASKPASS" = 1 ]; then
    read -r -s -p "Password for $CERT: " PW; echo
    printf 'pass = "%s"\n' "$(q "$PW")" >> "$CFG"; unset PW
  fi
fi
if [ -n "$CACERT" ]; then printf 'cacert = "%s"\n' "$(q "$CACERT")" | tee -a "$CFG" >> "$NOCFG"; fi

# ---------------------------------------------------------------- targets
NAMES=() TARGETS=()
add() { local n="$1" u="$2"; [ -n "$n" ] || { n="${u#*://}"; n="${n%%[.:/]*}"; }; NAMES+=("$n"); TARGETS+=("$u"); }
if [ -n "$FILE" ]; then
  [ -r "$FILE" ] || die "cannot read $FILE"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"; line="$(printf '%s' "$line" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')"
    [ -z "$line" ] && continue; case "$line" in \#*) continue ;; esac
    set -- $line
    if [ $# -ge 2 ] && [[ "$2" =~ ^https?:// ]]; then add "$1" "$2"; else add "" "$1"; fi
  done < "$FILE"
fi
for u in "${URLS[@]+"${URLS[@]}"}"; do add "" "$u"; done
[ ${#TARGETS[@]} -gt 0 ] || die "give --file or --url."

# ---------------------------------------------------------------- python for JSON shape (optional)
PY=""
for p in python3 /usr/libexec/platform-python python py; do
  if command -v "$p" >/dev/null 2>&1 && "$p" -c 'import json' >/dev/null 2>&1; then PY="$p"; break; fi
done

shape() { # $1 body file, $2 content-type -> "kind|summary|listpath|id|title|url|snippet|ready"
  local body="$1" ct="$2" first
  first="$(head -c 200 "$body" | tr -d ' \t\r\n' | cut -c1)"
  if printf '%s' "$ct" | grep -qi pdf; then echo "pdf|PDF document (the broker extracts its text)||||||no"; return; fi
  if ! printf '%s' "$ct" | grep -qi json && [ "$first" != "{" ] && [ "$first" != "[" ]; then
    if printf '%s' "$ct" | grep -qi html || grep -qi '<html' "$body"; then echo "html|web page ($ct)|||||| "
    elif printf '%s' "$ct" | grep -qi xml || [ "$first" = "<" ]; then echo "xml|XML (the broker maps it with paths like Envelope.Body.Result)||||||no"
    else echo "other|not JSON (${ct:-no content-type})|||||| "; fi
    return
  fi
  [ -n "$PY" ] || { echo "json|JSON (install python3 for shape analysis)||||||?"; return; }
  "$PY" -I - "$body" <<'PYEOF'
import json, re, sys
try:
    j = json.load(open(sys.argv[1], encoding="utf-8", errors="replace"))
except Exception:
    print("badjson|JSON did not parse||||||"); sys.exit()
def find(n, path, d):
    if isinstance(n, list):
        objs = [x for x in n if isinstance(x, dict)]
        return (path, objs) if objs else None
    if not isinstance(n, dict) or d >= 3: return None
    for k, v in n.items():
        r = find(v, f"{path}.{k}" if path else k, d + 1)
        if r: return r
    return None
def flat(o):
    out = []
    for k, v in (o or {}).items():
        if isinstance(v, dict): out += [f"{k}.{k2}" for k2, v2 in v.items() if not isinstance(v2, (dict, list))]
        elif not isinstance(v, list): out.append(k)
    return out
def pick(keys, pats):
    for p in pats:
        for k in keys:
            if re.search(p, k, re.I): return k
    return ""
ID = [r"^id$", r"^uri$", r"^key$", r"^recordid$", r"id$", r"uri$", r"number(\.value)?$"]
TI = [r"^title$", r"^name$", r"title(\.value)?$", r"name(\.value)?$", r"^subject$", r"^displayname$"]
lst = find(j, "", 0)
if not lst:
    keys = flat(j) if isinstance(j, dict) else []
    print(f"object|single object; keys: {', '.join(keys[:12])}||{pick(keys, ID)}|{pick(keys, TI)}|||no"); sys.exit()
path, items = lst
keys = flat(items[0])
i, t = pick(keys, ID), pick(keys, TI)
u = pick(keys, [r"^url$", r"^href$", r"^link$", r"url$", r"^_links\.webui$"])
s = pick(keys, [r"^snippet$", r"^summary$", r"^excerpt$", r"^description$", r"summary$", r"description$"])
ready = "yes" if path in ("results", "items") and i in ("id", "recordId") and t in ("title", "name") else "no"
p = path or "(top-level array)"
print(f"list|list at '{p}' ({len(items)} items); id={i} title={t}|{p}|{i}|{t}|{u}|{s}|{ready}")
PYEOF
}

# ---------------------------------------------------------------- HTTP helpers
# probe CFG METHOD URL OUTPREFIX [extra curl args...] -> sets RC (curl exit code), CODE (HTTP status)
probe() {
  local cfg="$1" method="$2" url="$3" pre="$4"; shift 4
  CODE="$(curl -sS -K "$cfg" -X "$method" --max-time "$TIMEOUT" -A "appcheck/1.0 (read-only compatibility probe)" \
    -H "Accept: application/json, text/html;q=0.8, */*;q=0.5" -D "$pre.h" -o "$pre.b" -w '%{http_code}' "$@" "$url" 2>"$pre.e")"
  RC=$?
}
# Name the single sign-on product from a URL, headers or page (same fingerprints as the broker).
gateway() {
  local t="$1"
  if   grep -Eqi 'siteminderagent|SMSESSION|login\.fcc' <<<"$t"; then echo "SiteMinder"
  elif grep -Eqi 'pkmslogin|PD-S-SESSION-ID|webseal' <<<"$t"; then echo "IBM WebSEAL"
  elif grep -Eqi 'my\.policy|MRHSession|F5_ST|/vdesk/' <<<"$t"; then echo "F5 access gateway"
  elif grep -Eqi 'pingaccess|/pa/oidc|PA\.[A-Za-z]+=' <<<"$t"; then echo "PingAccess"
  elif grep -Eqi '/adfs/ls|wa=wsignin|wsfed' <<<"$t"; then echo "ADFS"
  elif grep -Eqi 'login\.microsoftonline\.com|login\.windows\.net' <<<"$t"; then echo "Microsoft Entra ID"
  elif grep -Eqi 'Shibboleth\.sso|/idp/profile/SAML2' <<<"$t"; then echo "Shibboleth"
  elif grep -Eqi 'SAMLRequest|SAMLResponse|/saml2?/' <<<"$t"; then echo "SAML"
  elif grep -Eqi 'response_type=|/protocol/openid-connect/|/oauth2?/authorize' <<<"$t"; then echo "OIDC/OAuth"
  fi
}
hdr() { grep -i "^$2:" "$1" 2>/dev/null | tail -1 | cut -d: -f2- | tr -d '\r' | sed 's/^[[:space:]]*//; s/[[:space:]]*$//'; }
lc() { printf '%s' "$1" | tr '[:upper:]' '[:lower:]'; }

# ---------------------------------------------------------------- run
mkdir -p "$OUT" || die "cannot create $OUT"
STAMP="$(date +%Y%m%d-%H%M%S)"
TSV="$OUT/appcheck-$STAMP.tsv"; MD="$OUT/appcheck-$STAMP.md"; YAML="$OUT/apps.draft-$STAMP.yaml"
printf 'name\turl\tverdict\tcert\tstatus\tsignin\tsession_cookie\tcors\tdata\task\n' > "$TSV"
{ echo "# App compatibility report ($(date '+%Y-%m-%d %H:%M'))"; echo; echo "LibreChat origin: \`$ORIGIN\`"; echo
  echo "| App | Verdict | Cert | Sign-in | CORS | Data | What to do |"; echo "|---|---|---|---|---|---|---|"; } > "$MD"
{ echo "# Draft generated by appcheck.sh $(date '+%Y-%m-%dT%H:%M:%S'). Review before use."; echo "apps:"; } > "$YAML"
echo "Testing as LibreChat origin: $ORIGIN   (python for data shape: ${PY:-none})"
echo

for idx in "${!TARGETS[@]}"; do
  name="${NAMES[$idx]}" url="${TARGETS[$idx]}" W="$WORK/$idx"
  printf 'Checking %-18s %s\n' "$name" "$url"
  verdict="" ask="" certres="" signin="" cookies="" cors="" data="" status=""

  probe "$NOCFG" GET "$url" "$W.a"; rcA=$RC
  probe "$CFG"   GET "$url" "$W.b"; rcB=$RC; status="$CODE"
  probe "$CFG"   OPTIONS "$url" "$W.p" -H "Origin: $ORIGIN" -H "Access-Control-Request-Method: GET" -H "Access-Control-Request-Headers: $(lc "$HDR")"
  probe "$CFG"   GET "$url" "$W.c" -H "Origin: $ORIGIN"

  if [ $rcB -ne 0 ]; then
    err="$(tr '\n' ' ' < "$W.b.e" | sed 's/curl: ([0-9]*) //')"
    certres="connection failed even with your certificate: $err"
    case $rcB in
      58) verdict="CERT_NOT_LOADED"; ask="curl could not load your certificate or key: wrong password (use --pass), wrong file, or a PEM cert given without --key." ;;
      35|53|54|56|59|60|77|80|83|90|91) verdict="CERT_OR_TLS_FAILED"; ask="Check your cert is the one this app trusts, and that this machine trusts the app's server cert (--cacert on RHEL; --no-revoke on Windows if revocation checks fail)." ;;
      *) verdict="UNREACHABLE"; ask="Check the URL and the network path from this machine." ;;
    esac
  else
    if [[ "$url" == http://* ]]; then certres="no TLS (plain http): a certificate can't be used"
    elif [ $rcA -ne 0 ]; then certres="required at TLS (no cert = connection refused)"
    elif [ "$(head -1 "$W.a.h")" = "$(head -1 "$W.b.h")" ] && [ "$(cksum < "$W.a.b")" = "$(cksum < "$W.b.b")" ]; then certres="not required at TLS (same response without it)"
    else certres="optional at TLS (no cert -> $(head -1 "$W.a.h" | awk '{print $2}'), with cert -> $status; the responses differ)"; fi

    loc="$(hdr "$W.b.h" location)"; www="$(hdr "$W.b.h" www-authenticate)"; ct="$(hdr "$W.b.h" content-type)"
    signin="direct"
    if [ "$status" -ge 300 ] && [ "$status" -lt 400 ] && [ -n "$loc" ]; then
      case "$loc" in http*://*) abs="$loc" ;; /*) abs="$(printf '%s' "$url" | sed -E 's#^(https?://[^/]+).*#\1#')$loc" ;; *) abs="$loc" ;; esac
      lhost="$(printf '%s' "$abs" | sed -E 's#^https?://([^/:]+).*#\1#')"; uhost="$(printf '%s' "$url" | sed -E 's#^https?://([^/:]+).*#\1#')"
      if   printf '%s' "$abs" | grep -Eqi 'SAMLRequest|/saml|saml2'; then signin="SAML redirect to $lhost"
      elif printf '%s' "$abs" | grep -Eqi 'response_type=|/authorize|openid-connect|/oauth2?/'; then signin="OIDC/OAuth redirect to $lhost"
      elif printf '%s' "$abs" | grep -Eqi 'adfs|/ls/|wsfed|wa=wsignin'; then signin="ADFS/WS-Fed redirect to $lhost"
      elif [ "$lhost" = "$uhost" ]; then signin="redirect to the app's own login page ($(printf '%s' "$abs" | sed -E 's#^https?://[^/]+##; s#\?.*##'))"
      else signin="redirect to $lhost"; fi
    elif [ "$status" = 401 ] && printf '%s' "$www" | grep -Eqi 'Negotiate|NTLM'; then signin="Windows integrated login ($www)"
    elif [ "$status" = 401 ] && printf '%s' "$www" | grep -qi basic; then signin="HTTP Basic login"
    elif [ "$status" = 401 ]; then signin="401 ($www)"
    elif [ "$status" = 403 ]; then signin="403: cert accepted at TLS but not authorised for this URL"; fi
    page="$(head -c 200000 "$W.b.b" 2>/dev/null | tr -d '\0')"
    gw="$(gateway "$loc $(grep -i '^set-cookie:' "$W.b.h" | tr -d '\r') $page")"
    case "$signin" in SAML*|OIDC*|ADFS*|redirect\ to\ *) [ -n "$gw" ] && signin="$signin [$gw]" ;; esac
    if [ "$status" = 403 ] && grep -Eqi '403\.7|client certificate|certificate required' <<<"$page"; then
      signin="certificate requested after the connection opened (renegotiation)"
      probe "$CFG" GET "$url" "$W.r" --tls-max 1.2
      [ $RC -eq 0 ] && [ "$CODE" -ge 200 ] && [ "$CODE" -lt 300 ] && signin="$signin: works on TLS 1.2, fails on TLS 1.3"
    fi
    cookies="$(grep -i '^set-cookie:' "$W.b.h" | cut -d: -f2- | sed -E 's/^[[:space:]]*([^=]+)=.*/\1/' | tr -d '\r' | paste -sd, - | sed 's/,/, /g')"

    acao="$(hdr "$W.c.h" access-control-allow-origin)"; acac="$(lc "$(hdr "$W.c.h" access-control-allow-credentials)")"
    pacao="$(hdr "$W.p.h" access-control-allow-origin)"; pacac="$(lc "$(hdr "$W.p.h" access-control-allow-credentials)")"
    pacah=",$(lc "$(hdr "$W.p.h" access-control-allow-headers)" | tr -d ' '),"
    simple=0; pre=0
    [ "$acao" = "$ORIGIN" ] && [ "$acac" = "true" ] && simple=1
    [ "$pacao" = "$ORIGIN" ] && [ "$pacac" = "true" ] && [[ "$pacah" == *",$(lc "$HDR"),"* ]] && pre=1
    if   [ $simple = 1 ] && [ $pre = 1 ]; then cors="allowed (incl. $HDR header)"
    elif [ $simple = 1 ]; then cors="allowed for plain GETs only (preflight for $HDR refused)"
    elif [ "$acao" = "*" ]; then cors="wildcard '*' (browsers refuse this with credentials)"
    elif [ -n "$acao" ]; then cors="allows a different origin: $acao"
    else cors="not allowed (no Access-Control-Allow-Origin)"; fi

    sh_kind="" sh_path="" sh_id="" sh_title="" sh_url="" sh_snip="" sh_ready=""
    if [ "$status" -ge 200 ] && [ "$status" -lt 300 ]; then
      IFS='|' read -r sh_kind data sh_path sh_id sh_title sh_url sh_snip sh_ready <<< "$(shape "$W.b.b" "$ct")"
    fi

    direct=0; [ "$signin" = direct ] && [ "$status" -ge 200 ] && [ "$status" -lt 300 ] && direct=1
    mixed=0; case "$ORIGIN|$url" in https://*\|http://*) mixed=1 ;; esac
    if [ $direct = 1 ] && [ "$sh_kind" = html ] && grep -Eqi 'X-UA-Compatible[^>]+IE=(5|7|8|9|10|EmulateIE)|new[[:space:]]+ActiveXObject|<object[^>]+classid=' <<<"$page"; then
      verdict="LEGACY_IE"; ask="An Internet Explorer-mode page (IE mode / ActiveX). Look for a newer API on the same server; the page itself can't be read as data."
    elif [ $direct = 1 ] && [ "$sh_kind" = html ] && grep -Eqi 'signalr|new[[:space:]]+WebSocket\(|sockjs|stomp\.js' <<<"$page" && ! grep -Eqi '<table|<li' <<<"$page"; then
      verdict="LIVE_CONNECTION"; ask="Loads its data over WebSockets/SignalR, not plain requests. Needs a dedicated adapter; look for a REST endpoint too."
    elif [ $direct = 1 ] && [ "$sh_kind" = html ] && { [ -n "$gw" ] || grep -Eqi '<input[^>]+type=["'"'"']?password|j_security_check|SAMLRequest' <<<"$page"; }; then
      verdict="LOGIN_PAGE"; ask="Shows a sign-in page${gw:+ ($gw)} even with your certificate. The app needs its SSO session first: use the broker extension (it renews sign-in in a background tab), or find an API URL that accepts the certificate directly."
    elif [ $direct = 1 ] && { [ "$sh_kind" = html ] || [ "$sh_kind" = other ]; }; then
      verdict="NOT_AN_API"; ask="This URL returns a web page. Best: find the JSON API the page calls (F12 > Network > Fetch/XHR while you search). Otherwise the broker can read the page with CSS selectors (format: html, response.list: 'tr.result')."
    elif [ $direct = 1 ] && [ $mixed = 1 ]; then
      verdict="MIXED_CONTENT"; ask="Plain http:// app and LibreChat is https://: browsers block the page relay. Use the broker extension, or ask the owner for https."
    elif [ $direct = 1 ] && [ $simple = 1 ]; then
      case "$sh_ready" in
        yes) verdict="READY"; ask="Nothing." ;;
        "?") verdict="READY_CHECK_SHAPE"; ask="Nothing from the owner. Install python3 (or run appcheck.ps1) to check whether the broker needs a response mapping." ;;
        *)   verdict="READY_NEEDS_MAPPING"; ask="Nothing from the owner. The broker needs a response mapping for this shape."
             [ "$sh_kind" = pdf ] && ask="Nothing from the owner. PDFs are read as text: use this URL pattern as the fetch path." ;;
      esac
      [ $pre = 1 ] || ask="$ask Drop the $HDR header in the relay, or ask the owner to allow it."
    elif [ $direct = 1 ]; then
      verdict="NEEDS_CORS"; ask="Ask the owner to return 'Access-Control-Allow-Origin: $ORIGIN' and 'Access-Control-Allow-Credentials: true' (and allow the $HDR header on OPTIONS)."
    elif [ "$status" = 429 ] || [ "$status" = 503 ]; then
      verdict="RATE_LIMITED"; ask="Busy or rate-limiting (HTTP $status, Retry-After: $(hdr "$W.b.h" retry-after)). Run the check again later; the broker retries once by itself."
    else
      case "$signin" in
        "Windows integrated"*)
          verdict="WINDOWS_LOGIN"; ask="Kerberos/NTLM. Works through the page relay when the address is in the browser's integrated-auth allowlist (Windows: Local Intranet zone; Chrome policy AuthServerAllowlist) and the app allows CORS; the extension avoids the CORS part."
          if curl -V 2>/dev/null | grep -Eqi 'SPNEGO|GSS-API|Kerberos'; then
            probe "$NOCFG" GET "$url" "$W.k" --negotiate -u :
            [ "$CODE" -ge 200 ] && [ "$CODE" -lt 300 ] && ask="$ask Your Kerberos ticket works for it (HTTP $CODE)." || ask="$ask Your current Kerberos ticket was not accepted (HTTP $CODE; on RHEL run kinit first)."
          fi ;;
        certificate\ requested*) verdict="CERT_RENEGOTIATION"; ask="The server asks for the certificate only on some paths, by renegotiating. TLS 1.3 browsers can't do that. Ask the owner to require the certificate at connection start for the site (IIS: clientcertnegotiation=enable), or keep TLS 1.2 on it." ;;
        SAML*|OIDC*|ADFS*|redirect*) verdict="SESSION_APP"; ask="Uses a login flow${gw:+ ($gw)} then a session cookie. The broker extension handles it (renews sign-in in a background tab); the page relay can't follow the redirect. Also try the app's API URL: APIs sometimes accept the cert directly." ;;
        403*) verdict="NOT_AUTHORISED"; ask="Try a URL you can open in the browser; this one is forbidden for your cert." ;;
        *) verdict="UNKNOWN"; ask="Unexpected response (HTTP $status); see the TSV report." ;;
      esac
    fi

    if [ "$verdict" = READY ] || [ "$verdict" = READY_NEEDS_MAPPING ] || [ "$verdict" = READY_CHECK_SHAPE ] || [ "$verdict" = NEEDS_CORS ] || [ "$verdict" = MIXED_CONTENT ]; then
      base="$(printf '%s' "$url" | sed -E 's#^(https?://[^/]+).*#\1#')"; pq="${url#"$base"}"; [ -n "$pq" ] || pq="/"
      { echo "  $name:"; echo "    strategy: pki-relay"; echo "    baseUrl: $base"
        echo "    # tested URL: $pq  -> replace the search term with {query}"
        echo "    search: { path: \"$pq\", method: GET }"; echo "    fetch: { path: \"TODO/{id}\", method: GET }"
        [ "$sh_kind" = list ] && { echo "    # response mapping (needed when not results/items + id/title):"
          echo "    #   list: $sh_path   id: $sh_id   title: $sh_title   url: $sh_url   snippet: $sh_snip"; }
        [ "$verdict" = NEEDS_CORS ] && echo "    # BLOCKED until the owner allows $ORIGIN (CORS), or use the extension: relay: extension"
        [ "$verdict" = MIXED_CONTENT ] && echo "    relay: extension   # http:// app: only the extension can reach it from an https page"; } >> "$YAML"
    fi
  fi

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$url" "$verdict" "$certres" "$status" "$signin" "$cookies" "$cors" "$data" "$ask" >> "$TSV"
  printf '| %s | %s | %s | %s | %s | %s | %s |\n' "$name" "$verdict" "$certres" "$signin" "$cors" "$data" "$ask" | sed 's/|  *|/| |/g' >> "$MD"
done

echo
if command -v column >/dev/null 2>&1; then
  cut -f1,3,4,6,8,9 "$TSV" | column -t -s $'\t'
else
  cut -f1,3,6,8 "$TSV" | sed 's/\t/  |  /g'
fi
echo
awk -F'\t' 'NR > 1 { printf "%-18s %-20s %s\n", $1, $3, $10 }' "$TSV"
echo
echo "Saved: $TSV"
echo "Saved: $MD"
echo "Saved: $YAML"
echo "No secrets are written to these files; your certificate and password stay on this machine."
