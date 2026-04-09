#!/usr/bin/env python3
"""
Log10x SIEM Dependency Check — Splunk
Version: 1.1.0

Checks whether a log pattern has downstream dependencies in Splunk:
  - Saved searches (including alerts and scheduled searches)
  - Dashboard panels (Simple XML and Dashboard Studio)
  - Data models and accelerated data models
  - Event types
  - Correlation searches (Splunk Enterprise Security)

Install:
  curl -O https://dl.log10x.com/siem-check/siem-check-splunk.py
  curl -O https://dl.log10x.com/siem-check/SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing   # verify integrity

Usage:
  export SPLUNK_URL="https://your-splunk:8089"
  export SPLUNK_TOKEN="your-bearer-token"

  python3 siem-check-splunk.py --service payment-service --severity error
  python3 siem-check-splunk.py --service otel-collector --severity debug --keywords "exporter,batch"
  python3 siem-check-splunk.py --index main --sourcetype otel:collector --severity debug

The script queries Splunk's REST API (read-only) and prints a dependency report.
No data is sent anywhere — everything runs locally.

Required: Bearer token with 'user' role (Settings > Tokens).
Minimum capabilities: list_search, get_metadata.
"""

VERSION = "1.1.0"

import argparse
import json
import os
import re
import ssl
import sys
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET

# ── Splunk API helpers ──────────────────────────────────────────

def splunk_get(base_url, path, token, verify_ssl=True):
    """GET request to Splunk REST API. Returns raw text."""
    url = base_url.rstrip("/") + path
    # Request JSON output where supported
    if "?" in url:
        url += "&output_mode=json&count=0"
    else:
        url += "?output_mode=json&count=0"

    req = urllib.request.Request(url, headers={
        "Authorization": f"Bearer {token}",
    })

    ctx = None
    if not verify_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            return resp.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        print(f"  [API error] {e.code} on {path}: {body[:200]}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"  [Error] {path}: {e}", file=sys.stderr)
        return None

def splunk_get_json(base_url, path, token, verify_ssl=True):
    """GET request to Splunk REST API. Returns parsed JSON."""
    raw = splunk_get(base_url, path, token, verify_ssl)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        # Some endpoints return XML even when JSON is requested
        return None

# ── Matching logic (Strategy B+) ────────────────────────────────

SEV_MAP = {
    "critical": ["critical", "crit", "fatal", "emergency", "emerg", "panic", "alert"],
    "crit": ["critical", "crit", "fatal", "emergency", "emerg", "panic", "alert"],
    "fatal": ["fatal", "critical", "crit", "emergency", "panic"],
    "panic": ["panic", "fatal", "critical", "emergency"],
    "emergency": ["emergency", "emerg", "critical", "fatal", "panic"],
    "alert": ["alert", "critical", "crit"],
    "error": ["error", "err", "erro"],
    "err": ["error", "err", "erro"],
    "erro": ["error", "err", "erro"],
    "warning": ["warning", "warn"],
    "warn": ["warning", "warn"],
    "info": ["info", "information", "notice"],
    "notice": ["notice", "info"],
    "debug": ["debug", "debu", "trace", "verbose"],
    "debu": ["debug", "debu", "trace", "verbose"],
    "trace": ["trace", "debug", "verbose"],
    "verbose": ["verbose", "trace", "debug"],
}

def normalize(s):
    return s.lower().strip() if s else ""

def _is_negated(q, match_start):
    """Check if the match position is preceded by NOT or - (negation)."""
    prefix = q[:match_start].rstrip()
    return prefix.endswith("not") or prefix.endswith("-") or prefix.endswith("!")

def _word_boundary_search(q, term):
    """Search for term with word boundaries. Returns match or None."""
    pattern = r'(?<![a-zA-Z0-9_])' + re.escape(term) + r'(?![a-zA-Z0-9_])'
    return re.search(pattern, q)

def spl_matches(spl, service, severity, keywords, index=None, sourcetype=None):
    """
    Strategy B+ matching for SPL queries.
    Uses word boundaries to reduce false positives and skips negated matches.
    Returns (matches: bool, reason: str).
    """
    if not spl:
        return False, ""

    q = normalize(spl)
    svc = normalize(service)

    # Check service/source match
    svc_match = False
    match_detail = ""

    if svc:
        # SPL patterns: source=X, host=X, sourcetype=X, app=X
        svc_patterns = [
            re.compile(r'(?:source|host|app)\s*=\s*["\']?' + re.escape(svc)),
            re.compile(r'sourcetype\s*=\s*["\']?[^"\']*' + re.escape(svc)),
        ]
        for p in svc_patterns:
            m = p.search(q)
            if m and not _is_negated(q, m.start()):
                svc_match = True
                match_detail = "service"
                break

        if not svc_match:
            # Word-boundary fallback (only for service names >= 4 chars)
            if len(svc) >= 4:
                m = _word_boundary_search(q, svc)
                if m and not _is_negated(q, m.start()):
                    svc_match = True
                    match_detail = "service (word match)"

    # Check index match
    if index:
        idx = normalize(index)
        m = re.search(r'index\s*=\s*["\']?' + re.escape(idx), q)
        if m and not _is_negated(q, m.start()):
            svc_match = True
            match_detail = (match_detail + " + index") if match_detail else "index"

    # Check sourcetype match
    if sourcetype:
        st = normalize(sourcetype)
        m = re.search(r'sourcetype\s*=\s*["\']?' + re.escape(st), q)
        if m and not _is_negated(q, m.start()):
            svc_match = True
            match_detail = (match_detail + " + sourcetype") if match_detail else "sourcetype"

    if not svc_match:
        return False, ""

    # Check severity
    sev = normalize(severity)
    if sev:
        sev_variants = SEV_MAP.get(sev, [sev])

        has_severity_filter = bool(re.search(r'(?:log_?level|level|severity|status)\s*=', q))
        if has_severity_filter:
            sev_match = any(
                re.search(r'(?:log_?level|level|severity|status)\s*=\s*["\']?' + re.escape(v), q)
                for v in sev_variants
            )
            if not sev_match:
                return False, "same service but different severity"

    # Check keywords
    if keywords:
        kw_matches = [kw for kw in keywords if normalize(kw) in q]
        if not kw_matches:
            return True, f"{match_detail} match (no keyword overlap with: {', '.join(keywords)})"

    return True, f"{match_detail} + severity match"

# ── Scanners ────────────────────────────────────────────────────

def scan_saved_searches(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype):
    """Scan saved searches (includes alerts, scheduled searches, reports)."""
    print("\n── Saved Searches & Alerts ──")
    data = splunk_get_json(base_url, "/servicesNS/-/-/saved/searches", token, verify_ssl)
    if data is None:
        print("  Could not fetch saved searches.")
        return []

    entries = data.get("entry", [])
    hits = []
    for entry in entries:
        name = entry.get("name", "(unnamed)")
        content = entry.get("content", {})
        spl = content.get("search", "")
        is_alert = content.get("alert_type", "") != ""
        is_scheduled = content.get("is_scheduled", "0") == "1"

        # Detect correlation searches (Splunk Enterprise Security)
        is_correlation = content.get("action.correlationsearch.enabled", "0") == "1"

        matched, reason = spl_matches(spl, service, severity, keywords, index, sourcetype)
        if matched:
            if is_correlation:
                kind = "correlation search"
            elif is_alert:
                kind = "alert"
            elif is_scheduled:
                kind = "scheduled search"
            else:
                kind = "saved search"
            hits.append({
                "type": "saved_search",
                "name": name,
                "kind": kind,
                "query": spl[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  {h['kind'].title()}: {h['name']}")
            print(f"           SPL: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching saved searches found.")

    return hits

def scan_dashboards(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype):
    """Scan dashboard panels for SPL queries."""
    print("\n── Dashboards ──")
    data = splunk_get_json(base_url, "/servicesNS/-/-/data/ui/views", token, verify_ssl)
    if data is None:
        print("  Could not fetch dashboards.")
        return []

    entries = data.get("entry", [])
    total = len(entries)
    print(f"  Scanning {total} dashboards...")

    hits = []
    for i, entry in enumerate(entries):
        name = entry.get("name", "(unnamed)")
        content = entry.get("content", {})
        xml_str = content.get("eai:data", "")

        if (i + 1) % 50 == 0:
            print(f"  ... {i + 1}/{total}", file=sys.stderr)

        if not xml_str:
            continue

        # Extract SPL from XML <query> or <search> tags
        queries = []
        try:
            root = ET.fromstring(xml_str)
            for elem in root.iter():
                if elem.tag in ("query", "search") and elem.text:
                    queries.append(elem.text.strip())
        except ET.ParseError:
            # Try JSON format (Dashboard Studio)
            try:
                dashboard_json = json.loads(xml_str)
                for ds in dashboard_json.get("dataSources", {}).values():
                    q = ds.get("query", "")
                    if q:
                        queries.append(q)
            except (json.JSONDecodeError, AttributeError):
                pass

        for q in queries:
            matched, reason = spl_matches(q, service, severity, keywords, index, sourcetype)
            if matched:
                hits.append({
                    "type": "dashboard",
                    "name": name,
                    "query": q[:300],
                    "reason": reason,
                })
                break

    if hits:
        for h in hits:
            print(f"  WARNING  Dashboard: {h['name']}")
            print(f"           SPL: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching dashboards found.")

    return hits

def scan_data_models(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype):
    """Scan data models for search constraints."""
    print("\n── Data Models ──")
    data = splunk_get_json(base_url, "/servicesNS/-/-/datamodel/model", token, verify_ssl)
    if data is None:
        print("  Could not fetch data models (may require ES or premium app).")
        return []

    entries = data.get("entry", [])
    hits = []
    for entry in entries:
        name = entry.get("name", "(unnamed)")
        content = entry.get("content", {})
        desc = content.get("description", "")
        accel = content.get("acceleration", "0") == "1"

        # Data model descriptions contain the base search constraint
        matched, reason = spl_matches(desc, service, severity, keywords, index, sourcetype)
        if matched:
            hits.append({
                "type": "data_model",
                "name": name,
                "accelerated": accel,
                "query": desc[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            accel_tag = " (ACCELERATED)" if h["accelerated"] else ""
            print(f"  WARNING  Data Model: {h['name']}{accel_tag}")
            print(f"           Constraint: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching data models found.")

    return hits

def scan_event_types(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype):
    """Scan event types."""
    print("\n── Event Types ──")
    data = splunk_get_json(base_url, "/servicesNS/-/-/saved/eventtypes", token, verify_ssl)
    if data is None:
        print("  Could not fetch event types.")
        return []

    entries = data.get("entry", [])
    hits = []
    for entry in entries:
        name = entry.get("name", "(unnamed)")
        content = entry.get("content", {})
        spl = content.get("search", "")

        matched, reason = spl_matches(spl, service, severity, keywords, index, sourcetype)
        if matched:
            hits.append({
                "type": "event_type",
                "name": name,
                "query": spl[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  NOTICE   Event Type: {h['name']}")
            print(f"           Search: {h['query']}")
    else:
        print("  No matching event types found.")

    return hits

# ── Report ──────────────────────────────────────────────────────

def print_report(all_hits, service, severity, keywords, index, sourcetype):
    warnings = [h for h in all_hits if h["type"] in ("saved_search", "dashboard", "data_model")]
    notices = [h for h in all_hits if h["type"] in ("event_type",)]

    print("\n" + "=" * 64)
    print("DEPENDENCY CHECK REPORT — Splunk")
    print("=" * 64)
    parts = []
    if service:
        parts.append(f"service={service}")
    if index:
        parts.append(f"index={index}")
    if sourcetype:
        parts.append(f"sourcetype={sourcetype}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")
    print(f"  Pattern: {', '.join(parts)}")
    print()

    by_type = {}
    for h in all_hits:
        by_type.setdefault(h["type"], []).append(h)

    correlations = [h for h in by_type.get("saved_search", []) if h.get("kind") == "correlation search"]
    alerts = [h for h in by_type.get("saved_search", []) if h.get("kind") == "alert"]
    searches = [h for h in by_type.get("saved_search", []) if h.get("kind") not in ("alert", "correlation search")]
    print(f"  Correlation Searches: {len(correlations)} references")
    print(f"  Alerts:               {len(alerts)} references")
    print(f"  Saved Searches:       {len(searches)} references")
    print(f"  Dashboards:           {len(by_type.get('dashboard', []))} references")
    print(f"  Data Models:          {len(by_type.get('data_model', []))} references")
    print(f"  Event Types:          {len(by_type.get('event_type', []))} references")
    print()

    if warnings:
        names = []
        for h in warnings:
            if h["type"] == "saved_search":
                names.append(f"{h.get('kind', 'search')} \"{h['name']}\"")
            elif h["type"] == "dashboard":
                names.append(f"dashboard \"{h['name']}\"")
            elif h["type"] == "data_model":
                names.append(f"data model \"{h['name']}\"")
        detail = ", ".join(names[:5])
        if len(names) > 5:
            detail += f", and {len(names) - 5} more"
        print(f"  !! This pattern is referenced by {len(warnings)} alert/search/dashboard dependencies.")
        print(f"     {detail}")
        print(f"     Filtering it WILL affect these. Review before proceeding.")
    elif notices:
        print(f"  ~  {len(notices)} low-priority references (event types).")
        print(f"     Filtering is likely safe, but review the items above.")
    else:
        print(f"  OK No downstream dependencies found. Safe to filter.")

    print()
    print("  Limitations: This scan checks SPL query strings via keyword matching.")
    print("  It cannot resolve macros, eventtypes, or lookup tables that expand")
    print("  at search time. It may false-positive on short service names.")
    print("=" * 64)

# ── Main ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Check Splunk for downstream dependencies on a log pattern.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --service payment-service --severity error
  %(prog)s --index main --sourcetype otel:collector --severity debug
  %(prog)s --service nginx --keywords "502,upstream"

Environment variables:
  SPLUNK_URL     Splunk management URL (e.g., https://your-splunk:8089)
  SPLUNK_TOKEN   Bearer token (create in Settings > Tokens)

Permissions needed (read-only):
  list_search, get_metadata
        """,
    )
    parser.add_argument("--service", default="", help="Service / source name to check")
    parser.add_argument("--severity", default="", help="Severity level (error, warn, debug, fatal, etc.)")
    parser.add_argument("--keywords", default="", help="Comma-separated keywords from the log template")
    parser.add_argument("--index", default="", help="Splunk index name")
    parser.add_argument("--sourcetype", default="", help="Splunk sourcetype")
    parser.add_argument("--skip-dashboards", action="store_true", help="Skip dashboard scan (faster)")
    parser.add_argument("--no-verify-ssl", action="store_true", help="Skip SSL verification (self-signed certs)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args()

    base_url = os.environ.get("SPLUNK_URL", "")
    token = os.environ.get("SPLUNK_TOKEN", "")
    if not base_url or not token:
        print("Error: SPLUNK_URL and SPLUNK_TOKEN environment variables are required.", file=sys.stderr)
        print("Create a bearer token at: Settings > Tokens (requires 'user' role)", file=sys.stderr)
        sys.exit(1)

    service = args.service
    severity = args.severity
    index = args.index
    sourcetype = args.sourcetype
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else []
    verify_ssl = not args.no_verify_ssl
    if not verify_ssl:
        print("  *** WARNING: SSL verification is DISABLED. Connections are not secure. ***", file=sys.stderr)

    if not service and not index and not sourcetype:
        print("Error: At least one of --service, --index, or --sourcetype is required.", file=sys.stderr)
        sys.exit(1)

    if service and len(service) < 4:
        print(f"  Note: Short service name '{service}' may produce false positives.", file=sys.stderr)

    parts = []
    if service:
        parts.append(f"service={service}")
    if index:
        parts.append(f"index={index}")
    if sourcetype:
        parts.append(f"sourcetype={sourcetype}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")

    print(f"Log10x SIEM Dependency Check — Splunk v{VERSION}")
    print(f"Checking: {', '.join(parts)}")

    all_hits = []
    all_hits.extend(scan_saved_searches(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype))
    if not args.skip_dashboards:
        all_hits.extend(scan_dashboards(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype))
    all_hits.extend(scan_data_models(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype))
    all_hits.extend(scan_event_types(base_url, token, verify_ssl, service, severity, keywords, index, sourcetype))

    if args.json:
        print(json.dumps({"version": VERSION, "service": service, "severity": severity, "keywords": keywords,
                          "index": index, "sourcetype": sourcetype, "dependencies": all_hits}, indent=2))
    else:
        print_report(all_hits, service, severity, keywords, index, sourcetype)

if __name__ == "__main__":
    main()
