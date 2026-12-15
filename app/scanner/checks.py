"""Passive, non-destructive security checks.

Every check receives a context dict and returns a list of finding dicts.
observation: "confirmed" (directly observed fact), "potential" (a weakness whose
exploitability is not confirmed) or "not_completed" (check could not run)."""
import re


def _f(key, title, category, description, evidence, potential_impact, remediation,
       impact, likelihood, observation="confirmed"):
    return {"key": key, "title": title, "category": category, "description": description,
            "evidence": evidence, "potential_impact": potential_impact,
            "remediation": remediation, "impact": impact, "likelihood": likelihood,
            "observation": observation, "source": "Python engine"}


def _present(ctx):
    names = sorted(ctx["headers"].keys())
    return "Headers present: " + (", ".join(names[:14]) if names else "(none)")


def check_https(ctx):
    if ctx["scheme"] == "https":
        return []
    return [_f("no_https", "Website is served over HTTP (no HTTPS)", "Transport Security",
               "The final page was delivered over unencrypted HTTP.",
               f"Final URL after {len(ctx['chain']) - 1} redirect(s): {ctx['final_url']}",
               "Traffic can be read or modified by anyone on the network path, including credentials and session cookies.",
               "Obtain a TLS certificate, serve the site over HTTPS and redirect all HTTP requests to HTTPS.",
               5, 4)]


HEADER_RULES = [
    ("missing_csp", "content-security-policy", "Content-Security-Policy header not set",
     "No Content-Security-Policy header was returned.",
     "Without a CSP the browser has no policy limiting where scripts load from, which makes cross-site scripting easier to exploit.",
     "Add a Content-Security-Policy header, starting with a restrictive policy such as default-src 'self'.",
     3, 3, False),
    ("missing_hsts", "strict-transport-security", "Strict-Transport-Security (HSTS) header not set",
     "The HTTPS site does not tell browsers to always use HTTPS.",
     "Users can be downgraded to HTTP by an attacker on the network (SSL stripping).",
     "Add Strict-Transport-Security: max-age=31536000; includeSubDomains.",
     4, 2, True),
    ("missing_referrer", "referrer-policy", "Referrer-Policy header not set",
     "No Referrer-Policy header was returned.",
     "Full URLs, which may contain sensitive parameters, can leak to third-party sites.",
     "Add Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
     2, 2, False),
    ("missing_permissions", "permissions-policy", "Permissions-Policy header not set",
     "No Permissions-Policy header was returned.",
     "Browser features such as camera or geolocation are not explicitly restricted.",
     "Add a Permissions-Policy header that disables features the site does not use.",
     1, 2, False),
]


def check_security_headers(ctx):
    out, h = [], ctx["headers"]
    for key, header, title, desc, impact_text, fix, imp, lik, https_only in HEADER_RULES:
        if https_only and ctx["scheme"] != "https":
            continue
        if header not in h:
            out.append(_f(key, title, "Security Headers", desc,
                          f"'{header}' was absent from the response of {ctx['final_url']} "
                          f"(HTTP {ctx['status_code']}). {_present(ctx)}",
                          impact_text, fix, imp, lik, "potential"))
    xcto = h.get("x-content-type-options", "").lower()
    if "nosniff" not in xcto:
        evidence = ("'x-content-type-options' was absent." if not xcto else
                    f"'x-content-type-options' was '{xcto}' instead of 'nosniff'.")
        out.append(_f("missing_xcto", "X-Content-Type-Options: nosniff not set", "Security Headers",
                      "Browsers may MIME-sniff responses.", evidence + " " + _present(ctx),
                      "Content may be interpreted as a different type than declared, enabling some injection attacks.",
                      "Add X-Content-Type-Options: nosniff.", 2, 3, "potential"))
    csp = h.get("content-security-policy", "").lower()
    if "x-frame-options" not in h and "frame-ancestors" not in csp:
        out.append(_f("missing_framing", "No clickjacking (framing) protection", "Security Headers",
                      "Neither X-Frame-Options nor CSP frame-ancestors is set.",
                      "Neither 'x-frame-options' nor a CSP 'frame-ancestors' directive was present. " + _present(ctx),
                      "The site could be embedded in a hostile page to trick users into clicking hidden elements (clickjacking).",
                      "Add X-Frame-Options: DENY (or SAMEORIGIN) or CSP frame-ancestors 'self'.",
                      3, 3, "potential"))
    if h.get("access-control-allow-origin", "").strip() == "*":
        out.append(_f("cors_wildcard", "CORS allows any origin (*)", "Other Observations",
                      "Access-Control-Allow-Origin is set to a wildcard.",
                      "Access-Control-Allow-Origin: *",
                      "Any website can read responses from this endpoint; harmful if it returns non-public data.",
                      "Restrict CORS to specific trusted origins unless the content is fully public.",
                      2, 2, "potential"))
    return out


def check_cookies(ctx):
    missing = {"secure": [], "httponly": [], "samesite": []}
    for raw in ctx["set_cookies"]:
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        if ctx["scheme"] == "https" and not re.search(r"(^|;)\s*secure(;|$)", attrs):
            missing["secure"].append(name)
        if not re.search(r"(^|;)\s*httponly(;|$)", attrs):
            missing["httponly"].append(name)
        if "samesite=" not in attrs:
            missing["samesite"].append(name)
    out = []
    rules = [
        ("secure", "cookie_no_secure", "Cookie(s) missing the Secure attribute", 3, 3, "confirmed",
         "The cookie can be sent over unencrypted HTTP connections.",
         "Session or tracking cookies can be intercepted on insecure networks.",
         "Add the Secure attribute to all cookies."),
        ("httponly", "cookie_no_httponly", "Cookie(s) missing the HttpOnly attribute", 3, 3, "potential",
         "The cookie is readable by JavaScript.",
         "If the cookie holds a session and the site has an XSS flaw, the session could be stolen.",
         "Add HttpOnly to session and other sensitive cookies."),
        ("samesite", "cookie_no_samesite", "Cookie(s) missing the SameSite attribute", 2, 3, "potential",
         "No SameSite policy is declared.",
         "Cookies may be sent on cross-site requests, which can aid cross-site request forgery.",
         "Add SameSite=Lax (or Strict) to cookies."),
    ]
    for attr, key, title, imp, lik, obs, desc, impact_text, fix in rules:
        if missing[attr]:
            out.append(_f(key, title, "Cookie Security", desc,
                          "Affected cookie(s): " + ", ".join(sorted(set(missing[attr]))),
                          impact_text, fix, imp, lik, obs))
    return out


def check_tls(ctx):
    tls = ctx.get("tls") or {"state": "skipped"}
    state = tls["state"]
    if state == "ok":
        days = tls["days_left"]
        if days <= 14:
            return [_f("tls_expiring", "TLS certificate expires within 14 days", "TLS Certificate",
                       "The certificate is close to expiry.",
                       f"Expires {tls['not_after']} ({days} day(s) left). Issuer: {tls.get('issuer')}.",
                       "Once it expires, browsers will show security errors and users will lose trust or be unable to connect.",
                       "Renew the certificate and enable automatic renewal.", 3, 4)]
        if days <= 30:
            return [_f("tls_expiring", "TLS certificate expires within 30 days", "TLS Certificate",
                       "The certificate will expire soon.",
                       f"Expires {tls['not_after']} ({days} day(s) left). Issuer: {tls.get('issuer')}.",
                       "An outage and browser warnings will follow if it is not renewed.",
                       "Renew the certificate and enable automatic renewal.", 2, 3)]
        return []
    if state == "verify_failed":
        expired = "expired" in tls["error"].lower()
        return [_f("tls_invalid", "TLS certificate is expired" if expired else "TLS certificate failed validation",
                   "TLS Certificate", "The certificate could not be verified by a standard client.",
                   f"Verification error: {tls['error']}",
                   "Users see browser warnings and cannot be sure they are talking to the real site; connections may be intercepted.",
                   "Install a valid certificate from a trusted CA that matches the hostname and is not expired.",
                   4, 5)]
    if state == "unreachable":
        return [_f("tls_not_checked", "TLS certificate check could not be completed", "TLS Certificate",
                   "Port 443 could not be reached.", f"Reason: {tls['error']}",
                   "Certificate status is unknown.", "Re-run the scan when HTTPS is reachable.",
                   1, 1, "not_completed")]
    return []


def check_disclosure(ctx):
    out, h = [], ctx["headers"]
    server = h.get("server", "")
    if re.search(r"\d", server):
        out.append(_f("server_version_disclosure", "Server software version disclosed", "Information Disclosure",
                      "The Server header reveals a product and version.", f"Server: {server}",
                      "Attackers can look up known vulnerabilities for the exact version.",
                      "Configure the web server to hide version details (e.g. ServerTokens Prod, server_tokens off).",
                      2, 3))
    leaky = [n for n in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator") if n in h]
    if leaky:
        out.append(_f("header_disclosure", "Technology details exposed in response headers", "Information Disclosure",
                      "Headers reveal the framework or platform in use.",
                      "; ".join(f"{n}: {h[n]}" for n in leaky),
                      "Reveals the technology stack, helping attackers choose targeted attacks.",
                      "Remove these headers in the server or framework configuration.", 2, 3))
    return out


def check_security_txt(ctx):
    info = ctx.get("security_txt") or {"state": "skipped"}
    if info["state"] == "found":
        return []
    if info["state"] == "error":
        return [_f("security_txt_not_checked", "security.txt check could not be completed", "Security Policy",
                   "The security.txt request failed.", f"Reason: {info['error']}",
                   "Unknown.", "Re-run the scan.", 1, 1, "not_completed")]
    if info["state"] == "no_contact":
        return [_f("security_txt_invalid", "security.txt exists but has no Contact field", "Security Policy",
                   "RFC 9116 requires a Contact field.",
                   f"/.well-known/security.txt returned HTTP {info['status']} without 'Contact:'.",
                   "Researchers cannot report vulnerabilities responsibly.",
                   "Add a Contact: line (and Expires:) to security.txt.", 1, 3, "potential")]
    if info["state"] == "missing":
        return [_f("missing_security_txt", "security.txt file not found", "Security Policy",
                   "No security.txt is published at /.well-known/security.txt.",
                   f"GET /.well-known/security.txt returned HTTP {info['status']}.",
                   "There is no published way for researchers to report vulnerabilities.",
                   "Publish /.well-known/security.txt following RFC 9116.", 1, 2)]
    return []


PROFILE_CHECKS = {
    "quick": [check_https, check_security_headers, check_tls],
    "standard": [check_https, check_security_headers, check_cookies, check_tls,
                 check_disclosure, check_security_txt],
}


def run_all_checks(ctx, profile="standard"):
    findings = []
    for check in PROFILE_CHECKS.get(profile, PROFILE_CHECKS["standard"]):
        findings.extend(check(ctx))
    return findings