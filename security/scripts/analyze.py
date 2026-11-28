"""Passive analysis of one HTTP response: header quality, cookies, CORS, disclosure.

Pure functions, no network. Input is the response headers (lowercase names), the
raw Set-Cookie values, and the profile. Output is a list of finding dictionaries.
Header and cookie values are analysed but never returned or stored; findings carry
rule IDs, cookie names, and derived facts only.
"""

import re

HSTS_AGE_RE = re.compile(r"max-age\s*=\s*(\d+)", re.I)
SESSION_NAME_RE = re.compile(r"(sess|sid|auth|token|jwt|login|csrf)", re.I)
DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version")


def _finding(check_id, rule, severity, confidence, title, fix, verify, human=False, suffix=""):
    return {"check_id": check_id, "rule": rule, "severity": severity, "confidence": confidence,
            "title": title, "fix": fix, "verify": verify, "human": human, "suffix": suffix}


def parse_cookie(raw):
    parts = [p.strip() for p in raw.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for part in parts[1:]:
        key, _, value = part.partition("=")
        attrs[key.strip().lower()] = value.strip().lower()
    return name, attrs


def cookie_names(cookies):
    return sorted({parse_cookie(c)[0] for c in cookies if parse_cookie(c)[0]})


def parse_csp(value):
    directives = {}
    for chunk in value.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]
    return directives


def analyze_header_quality(headers, profile, is_https):
    out = []
    quality = profile.get("header_quality", {})

    hsts = headers.get("strict-transport-security")
    if hsts is not None and is_https:
        match = HSTS_AGE_RE.search(hsts)
        age = int(match.group(1)) if match else 0
        minimum = quality.get("hsts_min_max_age_seconds", 15552000)
        if age < minimum:
            out.append(_finding(
                "web.header_quality", "hsts.short_max_age", "low", "high",
                f"HSTS max-age is {age} seconds, below the {minimum} second minimum",
                f"Set Strict-Transport-Security max-age to at least {minimum}.",
                "Re-run; the HSTS max-age must meet the profile minimum."))

    csp = headers.get("content-security-policy")
    if csp is not None:
        directives = parse_csp(csp)
        script = directives.get("script-src", directives.get("default-src", []))
        guarded = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'"
                      for t in script)
        if "'unsafe-inline'" in script and not guarded:
            out.append(_finding(
                "web.header_quality", "csp.unsafe_inline", "medium", "high",
                "CSP allows inline scripts (unsafe-inline) without a nonce or hash",
                "Remove 'unsafe-inline' from script-src and use nonces or hashes.",
                "Re-run; script-src must not contain 'unsafe-inline' without a nonce or hash."))
        if "'unsafe-eval'" in script:
            out.append(_finding(
                "web.header_quality", "csp.unsafe_eval", "low", "high",
                "CSP allows eval-style code execution (unsafe-eval)",
                "Remove 'unsafe-eval' from script-src.",
                "Re-run; script-src must not contain 'unsafe-eval'."))
        if "*" in script:
            out.append(_finding(
                "web.header_quality", "csp.wildcard_script_source", "medium", "high",
                "CSP allows scripts from any origin (wildcard in script-src)",
                "Replace the wildcard in script-src with the exact origins required.",
                "Re-run; script-src must not contain a bare wildcard."))
        has_frame_ancestors = "frame-ancestors" in directives
    else:
        has_frame_ancestors = False
    if not has_frame_ancestors and "x-frame-options" not in headers:
        out.append(_finding(
            "web.header_quality", "clickjacking.no_frame_protection", "low", "high",
            "No framing protection (no CSP frame-ancestors and no X-Frame-Options)",
            "Send Content-Security-Policy frame-ancestors, or X-Frame-Options, for pages that must not be framed.",
            "Re-run; one of the two framing controls must be present."))
    return out


def analyze_cors(headers):
    origin = headers.get("access-control-allow-origin")
    if origin is None:
        return []
    credentials = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
    value = origin.strip().lower()
    if value == "*" and credentials:
        return [_finding("web.cors", "cors.wildcard_with_credentials", "medium", "high",
                         "CORS allows any origin together with credentials",
                         "Return a specific allowed origin, never a wildcard, when credentials are allowed.",
                         "Re-run; Access-Control-Allow-Origin must not be * when credentials are allowed.")]
    if value == "null":
        return [_finding("web.cors", "cors.null_origin", "medium", "high",
                         "CORS allows the null origin",
                         "Remove the null origin from the CORS allow list.",
                         "Re-run; Access-Control-Allow-Origin must not be null.")]
    if value == "*":
        return [_finding("web.cors", "cors.wildcard_origin", "info", "low",
                         "CORS allows any origin; confirm the response is meant to be public",
                         "If this response is not public, restrict Access-Control-Allow-Origin.",
                         "Confirm with the application owner that the resource is public.", human=True)]
    return []


def analyze_cookies(cookies, is_https):
    out = []
    seen = set()
    for raw in cookies:
        name, attrs = parse_cookie(raw)
        if not name or name in seen or attrs.get("max-age") == "0":
            continue
        seen.add(name)
        suffix = f"cookie {name}"
        session_like = bool(SESSION_NAME_RE.search(name))
        samesite = attrs.get("samesite")
        if is_https and "secure" not in attrs:
            out.append(_finding("web.cookies", "cookie.missing_secure", "medium", "high",
                                f"Cookie '{name}' is set without the Secure flag",
                                f"Add the Secure attribute to cookie '{name}'.",
                                f"Re-run; cookie '{name}' must carry Secure.", suffix=suffix))
        if "httponly" not in attrs:
            out.append(_finding("web.cookies", "cookie.missing_httponly",
                                "medium" if session_like else "low", "high",
                                f"Cookie '{name}' is set without the HttpOnly flag",
                                f"Add the HttpOnly attribute to cookie '{name}' unless scripts must read it.",
                                f"Re-run; cookie '{name}' must carry HttpOnly.", suffix=suffix))
        if samesite is None:
            out.append(_finding("web.cookies", "cookie.missing_samesite", "low", "high",
                                f"Cookie '{name}' is set without a SameSite attribute",
                                f"Add SameSite=Lax or SameSite=Strict to cookie '{name}'.",
                                f"Re-run; cookie '{name}' must carry SameSite.", suffix=suffix))
        elif samesite == "none" and "secure" not in attrs:
            out.append(_finding("web.cookies", "cookie.samesite_none_without_secure", "medium", "high",
                                f"Cookie '{name}' uses SameSite=None without Secure",
                                f"Add Secure to cookie '{name}' or use SameSite=Lax.",
                                f"Re-run; cookie '{name}' must not use SameSite=None without Secure.",
                                suffix=suffix))
    return out


def analyze_disclosure(headers):
    out = []
    for name in DISCLOSURE_HEADERS:
        if name in headers:
            out.append(_finding("web.server_header", f"info.{name.replace('-', '_')}", "low", "high",
                                f"Header '{name}' discloses technology details",
                                f"Remove the '{name}' header from responses.",
                                f"Re-run; '{name}' must be absent.", suffix=f"header {name}"))
    return out


def analyze_response(headers, cookies, profile, is_https):
    return (analyze_header_quality(headers, profile, is_https) + analyze_cors(headers)
            + analyze_cookies(cookies, is_https) + analyze_disclosure(headers))
