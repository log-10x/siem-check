#!/usr/bin/env python3
"""
Log10x SIEM Dependency Check — Datadog
Version: 1.1.0

Checks whether a log pattern has downstream dependencies in Datadog:
  - Monitors / Alerts (log alerts, composite monitors)
  - Log-based custom metrics
  - Dashboard widgets (log queries)
  - SLOs (log-based SLIs)
  - Saved views
  - Log pipelines (processors, filters)

Install:
  curl -O https://dl.log10x.com/siem-check/siem-check-datadog.py
  curl -O https://dl.log10x.com/siem-check/SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing   # verify integrity

Usage:
  export DD_API_KEY="your-api-key"
  export DD_APP_KEY="your-application-key"

  python3 siem-check-datadog.py --service payment-service --severity error
  python3 siem-check-datadog.py --service otel-collector --severity debug --keywords "exporter,batch"
  python3 siem-check-datadog.py --service payment-service   # any severity

The script queries Datadog's API (read-only) and prints a dependency report.
No data is sent anywhere — everything runs locally.

Required permissions: API Key + Application Key with default read access.
Create an Application Key at: Organization Settings > Application Keys.
"""

VERSION = "1.1.0"

import argparse
import json
import os
import re
import sys
import urllib.request
import urllib.error

# ── Datadog API helpers ─────────────────────────────────────────

DD_API = "https://api.datadoghq.com"

def dd_get(path, api_key, app_key):
    """GET request to Datadog API. Returns parsed JSON or None on error."""
    url = DD_API + path
    req = urllib.request.Request(url, headers={
        "DD-API-KEY": api_key,
        "DD-APPLICATION-KEY": app_key,
        "Content-Type": "application/json",
    })
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        print(f"  [API error] {e.code} on {path}: {body[:200]}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"  [Error] {path}: {e}", file=sys.stderr)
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

def query_matches(query_str, service, severity, keywords):
    """
    Strategy B+ matching: check if a Datadog query string references
    the same service AND (same severity OR no severity filter).
    Uses word boundaries to reduce false positives and skips negated matches.

    Returns (matches: bool, reason: str).
    """
    if not query_str:
        return False, ""

    q = normalize(query_str)
    svc = normalize(service)

    # Check service match — Datadog uses service:X, @service:X, source:X, host:X
    svc_match = False
    svc_patterns = [
        re.compile(r'(?:@)?service\s*:\s*["\']?' + re.escape(svc)),
        re.compile(r'source\s*:\s*["\']?' + re.escape(svc)),
        re.compile(r'host\s*:\s*["\']?' + re.escape(svc)),
    ]
    for p in svc_patterns:
        m = p.search(q)
        if m and not _is_negated(q, m.start()):
            svc_match = True
            break

    if not svc_match:
        # Word-boundary fallback (only for service names >= 4 chars to avoid noise)
        if len(svc) >= 4:
            m = _word_boundary_search(q, svc)
            if m and not _is_negated(q, m.start()):
                svc_match = True
        if not svc_match:
            return False, ""

    # Check severity
    sev = normalize(severity)
    if sev:
        sev_variants = SEV_MAP.get(sev, [sev])

        # Check if query has ANY severity filter
        has_severity_filter = bool(re.search(r'(?:status|level|severity|log_level|@level)\s*:', q))

        if has_severity_filter:
            sev_match = any(
                re.search(r'(?:status|level|severity|log_level|@level)\s*:\s*["\']?' + re.escape(v), q)
                for v in sev_variants
            )
            if not sev_match:
                return False, "same service but different severity"
        # If no severity filter in query, it captures ALL severities → match

    # Check keywords (if provided)
    if keywords:
        kw_matches = [kw for kw in keywords if normalize(kw) in q]
        if not kw_matches:
            return True, f"service match (no keyword overlap with: {', '.join(keywords)})"

    return True, "service + severity match"

# ── Scanners ────────────────────────────────────────────────────

def scan_monitors(api_key, app_key, service, severity, keywords):
    """Scan all Datadog monitors for dependencies."""
    print("\n── Monitors / Alerts ──")
    data = dd_get("/api/v1/monitor", api_key, app_key)
    if data is None:
        print("  Could not fetch monitors.")
        return []

    hits = []
    for mon in data:
        query = mon.get("query", "")
        name = mon.get("name", "(unnamed)")
        mon_type = mon.get("type", "")
        mon_id = mon.get("id", "")

        matched, reason = query_matches(query, service, severity, keywords)
        if matched:
            hits.append({
                "type": "monitor",
                "name": name,
                "id": mon_id,
                "monitor_type": mon_type,
                "query": query[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  Monitor #{h['id']}: {h['name']}")
            print(f"           Type: {h['monitor_type']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching monitors found.")

    return hits

def scan_log_metrics(api_key, app_key, service, severity, keywords):
    """Scan all log-based custom metrics."""
    print("\n── Log-Based Metrics ──")
    data = dd_get("/api/v2/logs/config/metrics", api_key, app_key)
    if data is None:
        print("  Could not fetch log-based metrics.")
        return []

    metrics = data.get("data", [])
    hits = []
    for m in metrics:
        attrs = m.get("attributes", {})
        metric_id = m.get("id", "")
        filt = attrs.get("filter", {})
        query = filt.get("query", "")

        matched, reason = query_matches(query, service, severity, keywords)
        if matched:
            group_by = [g.get("path", "") for g in attrs.get("group_by", [])]
            hits.append({
                "type": "log_metric",
                "name": metric_id,
                "query": query[:300],
                "group_by": group_by,
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  Metric: {h['name']}")
            print(f"           Filter: {h['query']}")
            if h["group_by"]:
                print(f"           Group by: {', '.join(h['group_by'])}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching log-based metrics found.")

    return hits

def scan_dashboards(api_key, app_key, service, severity, keywords):
    """Scan all dashboard widgets for log queries."""
    print("\n── Dashboards ──")
    listing = dd_get("/api/v1/dashboard", api_key, app_key)
    if listing is None:
        print("  Could not fetch dashboard list.")
        return []

    dashboards = listing.get("dashboards", [])
    total = len(dashboards)
    print(f"  Scanning {total} dashboards...")

    hits = []
    for i, db_summary in enumerate(dashboards):
        db_id = db_summary.get("id", "")
        db_title = db_summary.get("title", "(untitled)")

        if (i + 1) % 50 == 0:
            print(f"  ... {i + 1}/{total}", file=sys.stderr)

        db = dd_get(f"/api/v1/dashboard/{db_id}", api_key, app_key)
        if db is None:
            continue

        widget_queries = []
        _extract_widget_queries(db.get("widgets", []), widget_queries)

        for wq in widget_queries:
            matched, reason = query_matches(wq, service, severity, keywords)
            if matched:
                hits.append({
                    "type": "dashboard",
                    "name": db_title,
                    "id": db_id,
                    "query": wq[:300],
                    "reason": reason,
                })
                break

    if hits:
        for h in hits:
            print(f"  WARNING  Dashboard: {h['name']}")
            print(f"           ID: {h['id']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching dashboards found.")

    return hits

def _extract_widget_queries(widgets, out):
    """Recursively extract query strings from widget definitions."""
    for w in widgets:
        defn = w.get("definition", {})
        for req in defn.get("requests", []):
            if isinstance(req, dict):
                q = req.get("q", "")
                if q:
                    out.append(q)
                lq = req.get("log_query", {})
                if lq:
                    search = lq.get("search", {})
                    out.append(search.get("query", ""))
                for nested in req.get("queries", []):
                    if isinstance(nested, dict):
                        search = nested.get("search", {})
                        if search:
                            out.append(search.get("query", ""))
                        out.append(nested.get("query", ""))
        for child in defn.get("widgets", []):
            _extract_widget_queries([child], out)

def scan_slos(api_key, app_key, service, severity, keywords):
    """Scan SLOs for log-based SLIs."""
    print("\n── SLOs ──")
    data = dd_get("/api/v1/slo", api_key, app_key)
    if data is None:
        print("  Could not fetch SLOs.")
        return []

    slos = data.get("data", [])
    hits = []
    for slo in slos:
        name = slo.get("name", "(unnamed)")
        slo_id = slo.get("id", "")
        slo_type = slo.get("type", "")

        # Check log-based SLOs (type=metric with log-based numerator/denominator)
        query_str = ""
        if slo_type == "metric":
            q_obj = slo.get("query", {})
            query_str = f"{q_obj.get('numerator', '')} {q_obj.get('denominator', '')}"
        elif slo_type == "monitor":
            # Monitor-based SLOs — the dependency is via the monitor, already scanned
            continue

        matched, reason = query_matches(query_str, service, severity, keywords)
        if matched:
            hits.append({
                "type": "slo",
                "name": name,
                "id": slo_id,
                "query": query_str[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  SLO: {h['name']}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching SLOs found.")

    return hits

def scan_saved_views(api_key, app_key, service, severity, keywords):
    """Scan saved views (Log Explorer saved queries)."""
    print("\n── Saved Views ──")
    data = dd_get("/api/v2/logs/config/saved-views", api_key, app_key)
    if data is None:
        print("  Could not fetch saved views (may not be available on this plan).")
        return []

    views = data.get("data", [])
    hits = []
    for v in views:
        attrs = v.get("attributes", {})
        name = attrs.get("name", "(unnamed)")
        query = attrs.get("query", "")

        matched, reason = query_matches(query, service, severity, keywords)
        if matched:
            hits.append({
                "type": "saved_view",
                "name": name,
                "query": query[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  NOTICE   Saved view: {h['name']}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching saved views found.")

    return hits

def scan_pipelines(api_key, app_key, service, severity, keywords):
    """Scan log pipelines and processors."""
    print("\n── Log Pipelines ──")
    data = dd_get("/api/v1/logs/config/pipelines", api_key, app_key)
    if data is None:
        print("  Could not fetch pipelines.")
        return []

    hits = []
    for pipe in data:
        pipe_name = pipe.get("name", "(unnamed)")
        pipe_id = pipe.get("id", "")

        pipe_filter = pipe.get("filter", {}).get("query", "")
        pipe_matched, _ = query_matches(pipe_filter, service, severity, keywords)

        if pipe_matched:
            for proc in pipe.get("processors", []):
                proc_name = proc.get("name", proc.get("type", ""))
                hits.append({
                    "type": "pipeline",
                    "name": f"{pipe_name} > {proc_name}",
                    "id": pipe_id,
                    "query": pipe_filter[:300],
                    "reason": "pipeline processes logs from this service",
                })
                break

    if hits:
        for h in hits:
            print(f"  NOTICE   Pipeline: {h['name']}")
            print(f"           Filter: {h['query']}")
            print(f"           Note: Filtering this pattern may affect pipeline processing.")
    else:
        print("  No matching pipelines found.")

    return hits

# ── Report ──────────────────────────────────────────────────────

def print_report(all_hits, service, severity, keywords):
    warnings = [h for h in all_hits if h["type"] in ("monitor", "log_metric", "dashboard", "slo")]
    notices = [h for h in all_hits if h["type"] in ("saved_view", "pipeline")]

    print("\n" + "=" * 64)
    print("DEPENDENCY CHECK REPORT — Datadog")
    print("=" * 64)
    print(f"  Pattern: service={service}", end="")
    if severity:
        print(f", severity={severity}", end="")
    if keywords:
        print(f", keywords={','.join(keywords)}", end="")
    print()
    print()

    by_type = {}
    for h in all_hits:
        by_type.setdefault(h["type"], []).append(h)

    print(f"  Monitors/Alerts:   {len(by_type.get('monitor', []))} references")
    print(f"  Log-based Metrics: {len(by_type.get('log_metric', []))} references")
    print(f"  Dashboards:        {len(by_type.get('dashboard', []))} references")
    print(f"  SLOs:              {len(by_type.get('slo', []))} references")
    print(f"  Saved Views:       {len(by_type.get('saved_view', []))} references")
    print(f"  Log Pipelines:     {len(by_type.get('pipeline', []))} references")
    print()

    if warnings:
        names = []
        for h in warnings:
            if h["type"] == "monitor":
                names.append(f"monitor \"{h['name']}\"")
            elif h["type"] == "log_metric":
                names.append(f"metric \"{h['name']}\"")
            elif h["type"] == "dashboard":
                names.append(f"dashboard \"{h['name']}\"")
            elif h["type"] == "slo":
                names.append(f"SLO \"{h['name']}\"")
        detail = ", ".join(names[:5])
        if len(names) > 5:
            detail += f", and {len(names) - 5} more"
        print(f"  !! This pattern is referenced by {len(warnings)} alert/metric/dashboard/SLO dependencies.")
        print(f"     {detail}")
        print(f"     Filtering it WILL affect these. Review before proceeding.")
    elif notices:
        print(f"  ~  {len(notices)} low-priority references (saved views / pipelines).")
        print(f"     Filtering is likely safe, but review the items above.")
    else:
        print(f"  OK No downstream dependencies found. Safe to filter.")

    print()
    print("  Limitations: This scan checks query strings via keyword matching.")
    print("  It may miss indirect references (tags, facets, derived metrics).")
    print("  It may false-positive on short service names or common terms.")
    print("=" * 64)

# ── Main ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Check Datadog for downstream dependencies on a log pattern.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --service payment-service --severity error
  %(prog)s --service otel-collector --severity debug --keywords "exporter,batch"
  %(prog)s --service nginx                          # any severity

Environment variables:
  DD_API_KEY    Datadog API key
  DD_APP_KEY    Datadog Application key
  DD_SITE       Datadog site (default: datadoghq.com)
                Use datadoghq.eu for EU, ddog-gov.com for GovCloud

Permissions needed (read-only):
  dashboards_read, monitors_read, logs_read_config, slo_read
        """,
    )
    parser.add_argument("--service", required=True, help="Service name to check")
    parser.add_argument("--severity", default="", help="Severity level (error, warn, debug, fatal, etc.)")
    parser.add_argument("--keywords", default="", help="Comma-separated keywords from the log template")
    parser.add_argument("--site", default="", help="Datadog site (datadoghq.com, datadoghq.eu, ddog-gov.com)")
    parser.add_argument("--skip-dashboards", action="store_true", help="Skip dashboard scan (faster)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args()

    api_key = os.environ.get("DD_API_KEY", "")
    app_key = os.environ.get("DD_APP_KEY", "")
    if not api_key or not app_key:
        print("Error: DD_API_KEY and DD_APP_KEY environment variables are required.", file=sys.stderr)
        print("Create an Application Key at: Organization Settings > Application Keys", file=sys.stderr)
        sys.exit(1)

    site = args.site or os.environ.get("DD_SITE", "")
    if site:
        global DD_API
        DD_API = f"https://api.{site}"

    service = args.service
    severity = args.severity
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else []

    if len(service) < 4:
        print(f"  Note: Short service name '{service}' may produce false positives.", file=sys.stderr)

    print(f"Log10x SIEM Dependency Check — Datadog v{VERSION}")
    print(f"Checking: service={service}", end="")
    if severity:
        print(f", severity={severity}", end="")
    if keywords:
        print(f", keywords={','.join(keywords)}", end="")
    print()

    all_hits = []
    all_hits.extend(scan_monitors(api_key, app_key, service, severity, keywords))
    all_hits.extend(scan_log_metrics(api_key, app_key, service, severity, keywords))
    if not args.skip_dashboards:
        all_hits.extend(scan_dashboards(api_key, app_key, service, severity, keywords))
    all_hits.extend(scan_slos(api_key, app_key, service, severity, keywords))
    all_hits.extend(scan_saved_views(api_key, app_key, service, severity, keywords))
    all_hits.extend(scan_pipelines(api_key, app_key, service, severity, keywords))

    if args.json:
        print(json.dumps({"version": VERSION, "service": service, "severity": severity, "keywords": keywords, "dependencies": all_hits}, indent=2))
    else:
        print_report(all_hits, service, severity, keywords)

if __name__ == "__main__":
    main()
