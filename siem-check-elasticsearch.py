#!/usr/bin/env python3
"""
Log10x SIEM Dependency Check — Elasticsearch / Kibana
Version: 1.1.0

Checks whether a log pattern has downstream dependencies:
  - Kibana saved searches, visualizations, and dashboards
  - Watcher watches (classic alerting)
  - Kibana alerting rules (log threshold, ES query)
  - Elastic Security detection rules (SIEM rules)
  - Transforms (continuous aggregations)
  - ML anomaly detection jobs / datafeeds

Install:
  curl -O https://dl.log10x.com/siem-check/siem-check-elasticsearch.py
  curl -O https://dl.log10x.com/siem-check/SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing   # verify integrity

Usage:
  export ES_URL="https://your-elasticsearch:9200"
  export ES_API_KEY="your-base64-api-key"
  # OR
  export ES_USER="elastic"
  export ES_PASS="changeme"

  python3 siem-check-elasticsearch.py --service payment-service --severity error
  python3 siem-check-elasticsearch.py --service otel-collector --severity debug --keywords "exporter,batch"
  python3 siem-check-elasticsearch.py --index logs-otel-* --severity debug

For Kibana saved objects, set KIBANA_URL if different from ES_URL:
  export KIBANA_URL="https://your-kibana:5601"

The script queries Elasticsearch and Kibana APIs (read-only) and prints a dependency report.
No data is sent anywhere — everything runs locally.

Required: API key or basic auth with read access to .kibana* and monitor_watcher privilege.
"""

VERSION = "1.1.0"

import argparse
import base64
import json
import os
import re
import ssl
import sys
import urllib.request
import urllib.error

# ── API helpers ─────────────────────────────────────────────────

def make_headers(api_key=None, user=None, password=None):
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"ApiKey {api_key}"
    elif user and password:
        cred = base64.b64encode(f"{user}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {cred}"
    return headers

def http_request(url, headers, method="GET", body=None, verify_ssl=True):
    """HTTP request returning parsed JSON or None."""
    data = body.encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)

    ctx = None
    if not verify_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    try:
        with urllib.request.urlopen(req, timeout=30, context=ctx) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body_text = e.read().decode("utf-8", errors="replace")
        print(f"  [API error] {e.code} on {url}: {body_text[:200]}", file=sys.stderr)
        return None
    except Exception as e:
        print(f"  [Error] {url}: {e}", file=sys.stderr)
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

def query_matches(query_str, service, severity, keywords, index=None):
    """
    Strategy B+ matching for KQL / Lucene / ES query DSL.
    Uses word boundaries to reduce false positives and skips negated matches.
    Returns (matches: bool, reason: str).
    """
    if not query_str:
        return False, ""

    q = normalize(query_str) if isinstance(query_str, str) else normalize(json.dumps(query_str))
    svc = normalize(service)

    # Check service match
    svc_match = False
    match_detail = ""

    if svc:
        # KQL patterns: service.name: "X", service: "X", kubernetes.labels.app: "X"
        svc_patterns = [
            re.compile(r'service(?:\.name)?\s*:\s*["\']?' + re.escape(svc)),
            re.compile(r'(?:host|source|app|application)\s*:\s*["\']?' + re.escape(svc)),
            re.compile(r'kubernetes\.(?:labels\.app|container\.name|pod\.name)\s*:\s*["\']?[^"\']*' + re.escape(svc)),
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
        # Strip wildcards for matching
        idx_base = idx.rstrip("*-")
        if idx_base:
            m = _word_boundary_search(q, idx_base)
            if m and not _is_negated(q, m.start()):
                svc_match = True
                match_detail = (match_detail + " + index") if match_detail else "index"

    if not svc_match:
        return False, ""

    # Check severity
    sev = normalize(severity)
    if sev:
        sev_variants = SEV_MAP.get(sev, [sev])

        has_severity_filter = bool(re.search(r'(?:log\.level|level|severity|status)\s*:', q))
        if has_severity_filter:
            sev_match = any(
                re.search(r'(?:log\.level|level|severity|status)\s*:\s*["\']?' + re.escape(v), q)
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

def scan_saved_objects(kibana_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan Kibana saved objects: searches, visualizations, dashboards."""
    print("\n── Kibana Saved Objects ──")

    hits = []
    for obj_type in ["search", "visualization", "dashboard"]:
        page = 1
        per_page = 100
        while True:
            url = f"{kibana_url}/api/saved_objects/_find?type={obj_type}&per_page={per_page}&page={page}"
            kib_headers = {**headers, "kbn-xsrf": "true"}
            data = http_request(url, kib_headers, verify_ssl=verify_ssl)
            if data is None:
                break

            objects = data.get("saved_objects", [])
            for obj in objects:
                obj_id = obj.get("id", "")
                attrs = obj.get("attributes", {})
                title = attrs.get("title", "(unnamed)")

                # Extract query from searchSourceJSON
                query_str = ""
                meta = attrs.get("kibanaSavedObjectMeta", {})
                search_src = meta.get("searchSourceJSON", "")
                if search_src:
                    try:
                        ss = json.loads(search_src)
                        q = ss.get("query", {})
                        if isinstance(q, dict):
                            query_str = q.get("query", "")
                        elif isinstance(q, str):
                            query_str = q
                        # Also check filter array
                        for f in ss.get("filter", []):
                            if isinstance(f, dict):
                                query_str += " " + json.dumps(f.get("query", ""))
                    except (json.JSONDecodeError, TypeError):
                        pass

                # For dashboards, check panel references
                if obj_type == "dashboard":
                    panels = attrs.get("panelsJSON", "")
                    if panels:
                        query_str += " " + panels

                matched, reason = query_matches(query_str, service, severity, keywords, index)
                if matched:
                    hits.append({
                        "type": f"kibana_{obj_type}",
                        "name": title,
                        "id": obj_id,
                        "query": query_str[:300],
                        "reason": reason,
                    })

            if len(objects) < per_page:
                break
            page += 1

    if hits:
        for h in hits:
            label = h["type"].replace("kibana_", "").title()
            print(f"  WARNING  {label}: {h['name']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching saved objects found.")

    return hits

def scan_watcher(es_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan Watcher watches."""
    print("\n── Watcher Watches ──")

    body = json.dumps({"size": 1000})
    url = f"{es_url}/_watcher/_query/watches"
    data = http_request(url, headers, method="POST", body=body, verify_ssl=verify_ssl)

    if data is None:
        print("  Could not fetch watches (Watcher may not be available).")
        return []

    watches = data.get("watches", [])
    hits = []
    for w in watches:
        watch_id = w.get("_id", "")
        watch = w.get("watch", {})

        # Extract query from input.search
        input_search = watch.get("input", {}).get("search", {})
        request = input_search.get("request", {})
        query_body = request.get("body", {}).get("query", {})
        indices = request.get("indices", [])

        query_str = json.dumps(query_body) if query_body else ""
        if indices:
            query_str += " indices:" + ",".join(indices)

        matched, reason = query_matches(query_str, service, severity, keywords, index)
        if matched:
            hits.append({
                "type": "watcher",
                "name": watch_id,
                "query": query_str[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  Watch: {h['name']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching watches found.")

    return hits

def scan_alerting_rules(kibana_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan Kibana alerting rules."""
    print("\n── Kibana Alerting Rules ──")

    kib_headers = {**headers, "kbn-xsrf": "true"}
    page = 1
    per_page = 100
    hits = []

    while True:
        url = f"{kibana_url}/api/alerting/rules/_find?per_page={per_page}&page={page}"
        data = http_request(url, kib_headers, verify_ssl=verify_ssl)
        if data is None:
            print("  Could not fetch alerting rules.")
            break

        rules = data.get("data", [])
        for rule in rules:
            name = rule.get("name", "(unnamed)")
            rule_type = rule.get("rule_type_id", rule.get("alertTypeId", ""))
            params = rule.get("params", {})

            # Extract query depending on rule type
            query_str = ""
            if "esQuery" in params:
                query_str = params["esQuery"]
            elif "searchConfiguration" in params:
                sc = params["searchConfiguration"]
                if isinstance(sc, dict):
                    q = sc.get("query", {})
                    query_str = q.get("query", "") if isinstance(q, dict) else str(q)
            elif "criteria" in params:
                # Log threshold rules
                for crit in params.get("criteria", []):
                    if isinstance(crit, dict):
                        query_str += f" {crit.get('field', '')}:{crit.get('value', '')}"

            # Also check index patterns in params
            idx_patterns = params.get("index", params.get("indexPatterns", []))
            if idx_patterns:
                query_str += " index:" + ",".join(idx_patterns) if isinstance(idx_patterns, list) else f" index:{idx_patterns}"

            matched, reason = query_matches(query_str, service, severity, keywords, index)
            if matched:
                hits.append({
                    "type": "alerting_rule",
                    "name": name,
                    "rule_type": rule_type,
                    "query": query_str[:300],
                    "reason": reason,
                })

        if len(rules) < per_page:
            break
        page += 1

    if hits:
        for h in hits:
            print(f"  WARNING  Alert Rule: {h['name']}")
            print(f"           Type: {h['rule_type']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching alerting rules found.")

    return hits

def scan_security_rules(kibana_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan Elastic Security detection rules."""
    print("\n── Elastic Security Detection Rules ──")

    kib_headers = {**headers, "kbn-xsrf": "true"}
    page = 1
    per_page = 100
    hits = []

    while True:
        url = f"{kibana_url}/api/detection_engine/rules/_find?per_page={per_page}&page={page}"
        data = http_request(url, kib_headers, verify_ssl=verify_ssl)
        if data is None:
            # Security rules API may not be available (requires Elastic Security license)
            if page == 1:
                print("  Could not fetch security rules (Elastic Security may not be available).")
            break

        rules = data.get("data", [])
        for rule in rules:
            name = rule.get("name", "(unnamed)")
            rule_id = rule.get("id", "")
            rule_type = rule.get("type", "")

            # Extract query based on rule type
            query_str = ""
            if rule_type in ("query", "saved_query", "threshold", "new_terms"):
                query_str = rule.get("query", "")
            elif rule_type == "eql":
                query_str = rule.get("query", "")
            elif rule_type == "esql":
                query_str = rule.get("query", "")

            # Check index patterns
            idx_patterns = rule.get("index", [])
            if idx_patterns:
                query_str += " index:" + ",".join(idx_patterns)

            # Check filters
            filters = rule.get("filters", [])
            for f in filters:
                if isinstance(f, dict):
                    query_str += " " + json.dumps(f.get("query", ""))

            matched, reason = query_matches(query_str, service, severity, keywords, index)
            if matched:
                hits.append({
                    "type": "security_rule",
                    "name": name,
                    "id": rule_id,
                    "rule_type": rule_type,
                    "query": query_str[:300],
                    "reason": reason,
                })

        if len(rules) < per_page:
            break
        page += 1

    if hits:
        for h in hits:
            print(f"  WARNING  Security Rule: {h['name']}")
            print(f"           Type: {h['rule_type']}")
            print(f"           Query: {h['query']}")
            if h["reason"]:
                print(f"           Match: {h['reason']}")
    else:
        print("  No matching security rules found.")

    return hits

def scan_transforms(es_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan Elasticsearch transforms."""
    print("\n── Transforms ──")
    data = http_request(f"{es_url}/_transform?size=1000", headers, verify_ssl=verify_ssl)
    if data is None:
        print("  Could not fetch transforms.")
        return []

    transforms = data.get("transforms", [])
    hits = []
    for t in transforms:
        t_id = t.get("id", "")
        source = t.get("source", {})
        query = source.get("query", {})
        indices = source.get("index", [])

        query_str = json.dumps(query) if query else ""
        if indices:
            idx_list = indices if isinstance(indices, list) else [indices]
            query_str += " index:" + ",".join(idx_list)

        matched, reason = query_matches(query_str, service, severity, keywords, index)
        if matched:
            hits.append({
                "type": "transform",
                "name": t_id,
                "query": query_str[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  WARNING  Transform: {h['name']}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching transforms found.")

    return hits

def scan_ml_jobs(es_url, headers, verify_ssl, service, severity, keywords, index):
    """Scan ML anomaly detection jobs and their datafeeds."""
    print("\n── ML Anomaly Detection Jobs ──")
    data = http_request(f"{es_url}/_ml/datafeeds", headers, verify_ssl=verify_ssl)
    if data is None:
        print("  Could not fetch ML datafeeds (ML may not be available).")
        return []

    datafeeds = data.get("datafeeds", [])
    hits = []
    for df in datafeeds:
        df_id = df.get("datafeed_id", "")
        job_id = df.get("job_id", "")
        query = df.get("query", {})
        indices = df.get("indices", [])

        query_str = json.dumps(query) if query else ""
        if indices:
            query_str += " index:" + ",".join(indices)

        matched, reason = query_matches(query_str, service, severity, keywords, index)
        if matched:
            hits.append({
                "type": "ml_job",
                "name": f"{job_id} (datafeed: {df_id})",
                "query": query_str[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  NOTICE   ML Job: {h['name']}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching ML jobs found.")

    return hits

# ── Report ──────────────────────────────────────────────────────

def print_report(all_hits, service, severity, keywords, index):
    print("\n" + "=" * 64)
    print("DEPENDENCY CHECK REPORT — Elasticsearch / Kibana")
    print("=" * 64)
    parts = []
    if service:
        parts.append(f"service={service}")
    if index:
        parts.append(f"index={index}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")
    print(f"  Pattern: {', '.join(parts)}")
    print()

    by_type = {}
    for h in all_hits:
        by_type.setdefault(h["type"], []).append(h)

    print(f"  Saved Searches:    {len(by_type.get('kibana_search', []))} references")
    print(f"  Visualizations:    {len(by_type.get('kibana_visualization', []))} references")
    print(f"  Dashboards:        {len(by_type.get('kibana_dashboard', []))} references")
    print(f"  Watcher Watches:   {len(by_type.get('watcher', []))} references")
    print(f"  Alerting Rules:    {len(by_type.get('alerting_rule', []))} references")
    print(f"  Security Rules:    {len(by_type.get('security_rule', []))} references")
    print(f"  Transforms:        {len(by_type.get('transform', []))} references")
    print(f"  ML Jobs:           {len(by_type.get('ml_job', []))} references")
    print()

    warnings = [h for h in all_hits if h["type"] in ("kibana_search", "kibana_visualization", "kibana_dashboard", "watcher", "alerting_rule", "security_rule", "transform")]
    notices = [h for h in all_hits if h["type"] in ("ml_job",)]

    if warnings:
        names = []
        for h in warnings:
            label = h["type"].replace("kibana_", "").replace("_", " ").title()
            names.append(f"{label} \"{h['name']}\"")
        detail = ", ".join(names[:5])
        if len(names) > 5:
            detail += f", and {len(names) - 5} more"
        print(f"  !! This pattern is referenced by {len(warnings)} dependencies.")
        print(f"     {detail}")
        print(f"     Filtering it WILL affect these. Review before proceeding.")
    elif notices:
        print(f"  ~  {len(notices)} low-priority references (ML jobs).")
        print(f"     Filtering is likely safe, but review the items above.")
    else:
        print(f"  OK No downstream dependencies found. Safe to filter.")

    print()
    print("  Limitations: This scan checks KQL/Lucene/DSL query strings via")
    print("  keyword matching. It cannot resolve runtime fields, field aliases,")
    print("  or enrich policies. It may false-positive on short service names.")
    print("=" * 64)

# ── Main ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Check Elasticsearch/Kibana for downstream dependencies on a log pattern.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --service payment-service --severity error
  %(prog)s --index logs-otel-* --severity debug
  %(prog)s --service nginx --keywords "502,upstream"

Environment variables:
  ES_URL         Elasticsearch URL (e.g., https://localhost:9200)
  ES_API_KEY     Elasticsearch API key (base64 encoded id:key)
  ES_USER        Basic auth username (alternative to API key)
  ES_PASS        Basic auth password
  KIBANA_URL     Kibana URL (defaults to ES_URL on port 5601)

Permissions needed (read-only):
  read (.kibana*), monitor_watcher, manage_security (for detection rules)
        """,
    )
    parser.add_argument("--service", default="", help="Service name to check")
    parser.add_argument("--severity", default="", help="Severity level (error, warn, debug, fatal, etc.)")
    parser.add_argument("--keywords", default="", help="Comma-separated keywords from the log template")
    parser.add_argument("--index", default="", help="Index pattern to check (e.g., logs-otel-*)")
    parser.add_argument("--no-verify-ssl", action="store_true", help="Skip SSL verification")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args()

    es_url = os.environ.get("ES_URL", "").rstrip("/")
    kibana_url = os.environ.get("KIBANA_URL", "").rstrip("/")
    api_key = os.environ.get("ES_API_KEY", "")
    user = os.environ.get("ES_USER", "")
    password = os.environ.get("ES_PASS", "")

    if not es_url:
        print("Error: ES_URL environment variable is required.", file=sys.stderr)
        sys.exit(1)
    if not api_key and not user:
        print("Error: ES_API_KEY or ES_USER+ES_PASS is required.", file=sys.stderr)
        sys.exit(1)

    if not kibana_url:
        # Guess Kibana URL from ES URL
        kibana_url = es_url.replace(":9200", ":5601")

    headers = make_headers(api_key, user, password)
    verify_ssl = not args.no_verify_ssl
    if not verify_ssl:
        print("  *** WARNING: SSL verification is DISABLED. Connections are not secure. ***", file=sys.stderr)

    service = args.service
    severity = args.severity
    index = args.index
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else []

    if not service and not index:
        print("Error: At least one of --service or --index is required.", file=sys.stderr)
        sys.exit(1)

    if service and len(service) < 4:
        print(f"  Note: Short service name '{service}' may produce false positives.", file=sys.stderr)

    parts = []
    if service:
        parts.append(f"service={service}")
    if index:
        parts.append(f"index={index}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")

    print(f"Log10x SIEM Dependency Check — Elasticsearch / Kibana v{VERSION}")
    print(f"Checking: {', '.join(parts)}")

    all_hits = []
    all_hits.extend(scan_saved_objects(kibana_url, headers, verify_ssl, service, severity, keywords, index))
    all_hits.extend(scan_watcher(es_url, headers, verify_ssl, service, severity, keywords, index))
    all_hits.extend(scan_alerting_rules(kibana_url, headers, verify_ssl, service, severity, keywords, index))
    all_hits.extend(scan_security_rules(kibana_url, headers, verify_ssl, service, severity, keywords, index))
    all_hits.extend(scan_transforms(es_url, headers, verify_ssl, service, severity, keywords, index))
    all_hits.extend(scan_ml_jobs(es_url, headers, verify_ssl, service, severity, keywords, index))

    if args.json:
        print(json.dumps({"version": VERSION, "service": service, "severity": severity, "keywords": keywords,
                          "index": index, "dependencies": all_hits}, indent=2))
    else:
        print_report(all_hits, service, severity, keywords, index)

if __name__ == "__main__":
    main()
