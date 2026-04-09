#!/usr/bin/env python3
"""
Log10x SIEM Dependency Check — AWS CloudWatch
Version: 1.1.0

Checks whether a log pattern has downstream dependencies in CloudWatch:
  - Metric filters on log groups (and alarms on those metrics)
  - Saved Logs Insights queries
  - CloudWatch dashboard widgets with log queries
  - Subscription filters (Lambda, Kinesis, Firehose destinations)

Install:
  curl -O https://dl.log10x.com/siem-check/siem-check-cloudwatch.py
  curl -O https://dl.log10x.com/siem-check/SHA256SUMS
  sha256sum -c SHA256SUMS --ignore-missing   # verify integrity

Usage:
  pip3 install boto3    # if not already installed

  python3 siem-check-cloudwatch.py --service payment-service --severity error
  python3 siem-check-cloudwatch.py --log-group /aws/ecs/otel-collector --severity debug
  python3 siem-check-cloudwatch.py --service otel-collector --keywords "exporter,batch"

AWS credentials are read from standard locations:
  - Environment: AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, AWS_REGION
  - ~/.aws/credentials profile
  - IAM instance role

Required IAM permissions (read-only):
  logs:DescribeLogGroups, logs:DescribeMetricFilters, logs:DescribeQueryDefinitions,
  logs:DescribeSubscriptionFilters,
  cloudwatch:DescribeAlarms, cloudwatch:DescribeInsightRules,
  cloudwatch:ListDashboards, cloudwatch:GetDashboard

No data is sent anywhere — everything runs locally.
"""

VERSION = "1.1.0"

import argparse
import json
import re
import sys

try:
    import boto3
except ImportError:
    print("Error: boto3 is required. Install with: pip3 install boto3", file=sys.stderr)
    sys.exit(1)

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
    Strategy B+ matching for CloudWatch Logs Insights queries and metric filter patterns.
    Uses word boundaries to reduce false positives and skips negated matches.
    Returns (matches: bool, reason: str).
    """
    if not query_str:
        return False, ""

    q = normalize(query_str)
    svc = normalize(service)

    # Check service match
    svc_match = False
    if svc:
        # Word-boundary match (only for service names >= 4 chars)
        if len(svc) >= 4:
            m = _word_boundary_search(q, svc)
            if m and not _is_negated(q, m.start()):
                svc_match = True
        else:
            # For short names, require exact substring (higher false positive risk)
            if svc in q:
                svc_match = True

    if not svc_match and not service:
        # If no service specified, we're matching by log group only (handled by caller)
        svc_match = True

    if not svc_match:
        return False, ""

    # Check severity
    sev = normalize(severity)
    if sev:
        sev_variants = SEV_MAP.get(sev, [sev])

        has_severity_filter = bool(re.search(r'(?:level|severity|@log_level|log_level)', q))
        if has_severity_filter:
            sev_match = any(
                _word_boundary_search(q, v) for v in sev_variants
            )
            if not sev_match:
                return False, "same service but different severity"

    # Check keywords
    if keywords:
        kw_matches = [kw for kw in keywords if normalize(kw) in q]
        if not kw_matches:
            return True, "service match (no keyword overlap)"

    return True, "service + severity match"

def log_group_matches(log_group_name, service, target_log_group):
    """Check if a log group name matches the service or target."""
    if target_log_group:
        lg = normalize(log_group_name)
        tgt = normalize(target_log_group)
        return tgt in lg or lg == tgt
    if service:
        return normalize(service) in normalize(log_group_name)
    return False

# ── Log group cache ─────────────────────────────────────────────

_log_group_cache = None

def get_matching_log_groups(logs_client, service, target_log_group):
    """Get matching log groups, caching the result for reuse across scanners."""
    global _log_group_cache
    if _log_group_cache is not None:
        return _log_group_cache

    matching = []
    paginator = logs_client.get_paginator("describe_log_groups")
    for page in paginator.paginate():
        for lg in page.get("logGroups", []):
            lg_name = lg.get("logGroupName", "")
            if log_group_matches(lg_name, service, target_log_group):
                matching.append(lg_name)

    _log_group_cache = matching
    return matching

# ── Scanners ────────────────────────────────────────────────────

def scan_metric_filters(logs_client, cw_client, service, severity, keywords, target_log_group):
    """Scan metric filters on log groups, then find alarms on those metrics."""
    print("\n── Metric Filters & Associated Alarms ──")

    matching_log_groups = get_matching_log_groups(logs_client, service, target_log_group)

    if not matching_log_groups:
        print(f"  No log groups matching '{target_log_group or service}' found.")
        return []

    print(f"  Found {len(matching_log_groups)} matching log groups.")

    hits = []
    metric_names_to_check = []

    for lg_name in matching_log_groups:
        paginator = logs_client.get_paginator("describe_metric_filters")
        for page in paginator.paginate(logGroupName=lg_name):
            for mf in page.get("metricFilters", []):
                filter_name = mf.get("filterName", "")
                filter_pattern = mf.get("filterPattern", "")

                # Metric filter patterns use CloudWatch filter syntax
                # Check both the pattern text and severity/keywords
                matched, reason = query_matches(filter_pattern, "", severity, keywords)
                if matched or not severity:
                    # This metric filter is on a matching log group
                    for mt in mf.get("metricTransformations", []):
                        metric_name = mt.get("metricName", "")
                        metric_ns = mt.get("metricNamespace", "")
                        metric_names_to_check.append((metric_ns, metric_name))
                        hits.append({
                            "type": "metric_filter",
                            "name": filter_name,
                            "log_group": lg_name,
                            "filter_pattern": filter_pattern[:300],
                            "metric": f"{metric_ns}/{metric_name}",
                            "reason": reason or "log group match",
                        })

    # Now check if any alarms reference these metrics
    alarm_hits = []
    if metric_names_to_check:
        paginator = cw_client.get_paginator("describe_alarms")
        for page in paginator.paginate():
            for alarm in page.get("MetricAlarms", []):
                alarm_ns = alarm.get("Namespace", "")
                alarm_metric = alarm.get("MetricName", "")
                alarm_name = alarm.get("AlarmName", "")

                for ns, mn in metric_names_to_check:
                    if alarm_ns == ns and alarm_metric == mn:
                        alarm_hits.append({
                            "type": "alarm",
                            "name": alarm_name,
                            "metric": f"{ns}/{mn}",
                            "reason": "alarm on log-derived metric",
                        })
                        break

    all_hits = hits + alarm_hits

    if all_hits:
        for h in all_hits:
            if h["type"] == "metric_filter":
                print(f"  WARNING  Metric Filter: {h['name']}")
                print(f"           Log group: {h['log_group']}")
                print(f"           Pattern: {h['filter_pattern']}")
                print(f"           Metric: {h['metric']}")
            elif h["type"] == "alarm":
                print(f"  WARNING  Alarm: {h['name']}")
                print(f"           Metric: {h['metric']}")
                print(f"           Note: This alarm monitors a log-derived metric.")
    else:
        print("  No matching metric filters found.")

    return all_hits

def scan_subscription_filters(logs_client, service, severity, keywords, target_log_group):
    """Scan subscription filters on matching log groups."""
    print("\n── Subscription Filters ──")

    matching_log_groups = get_matching_log_groups(logs_client, service, target_log_group)

    if not matching_log_groups:
        print(f"  No log groups matching '{target_log_group or service}' found.")
        return []

    hits = []
    for lg_name in matching_log_groups:
        try:
            resp = logs_client.describe_subscription_filters(logGroupName=lg_name)
            for sf in resp.get("subscriptionFilters", []):
                filter_name = sf.get("filterName", "")
                filter_pattern = sf.get("filterPattern", "")
                dest_arn = sf.get("destinationArn", "")

                # Check if the filter pattern matches our severity/keywords
                matched, reason = query_matches(filter_pattern, "", severity, keywords)
                if matched or not filter_pattern:
                    # Subscription filter on matching log group
                    # Determine destination type
                    if ":lambda:" in dest_arn:
                        dest_type = "Lambda"
                    elif ":kinesis:" in dest_arn:
                        dest_type = "Kinesis"
                    elif ":firehose:" in dest_arn:
                        dest_type = "Firehose"
                    else:
                        dest_type = "Unknown"

                    hits.append({
                        "type": "subscription_filter",
                        "name": filter_name,
                        "log_group": lg_name,
                        "filter_pattern": filter_pattern[:300] if filter_pattern else "(all events)",
                        "destination": dest_type,
                        "destination_arn": dest_arn,
                        "reason": reason or "log group match",
                    })
        except Exception:
            continue

    if hits:
        for h in hits:
            print(f"  WARNING  Subscription Filter: {h['name']}")
            print(f"           Log group: {h['log_group']}")
            print(f"           Pattern: {h['filter_pattern']}")
            print(f"           Destination: {h['destination']} ({h['destination_arn']})")
    else:
        print("  No matching subscription filters found.")

    return hits

def scan_contributor_insights(cw_client, service, severity, keywords, target_log_group, matching_log_groups):
    """Scan CloudWatch Contributor Insights rules."""
    print("\n── Contributor Insights Rules ──")

    try:
        rules = cw_client.describe_insight_rules().get("InsightRules", [])
    except Exception:
        print("  Could not fetch Contributor Insights rules.")
        return []

    hits = []
    for rule in rules:
        rule_name = rule.get("Name", "")
        rule_def = rule.get("Definition", "")
        rule_state = rule.get("State", "")

        if rule_state != "ENABLED":
            continue

        # Check if the rule definition references any matching log group
        rule_def_lower = normalize(rule_def)
        lg_match = False
        for lg in matching_log_groups:
            if normalize(lg) in rule_def_lower:
                lg_match = True
                break

        if not lg_match:
            continue

        # Check if the rule definition matches our service/severity/keywords
        matched, reason = query_matches(rule_def, service, severity, keywords)
        if matched or lg_match:
            hits.append({
                "type": "contributor_insights",
                "name": rule_name,
                "definition": rule_def[:300],
                "reason": reason or "log group match",
            })

    if hits:
        for h in hits:
            print(f"  WARNING  Contributor Insights Rule: {h['name']}")
            print(f"           Definition: {h['definition']}")
    else:
        print("  No matching Contributor Insights rules found.")

    return hits

def scan_saved_queries(logs_client, service, severity, keywords, target_log_group):
    """Scan CloudWatch Logs Insights saved query definitions."""
    print("\n── Saved Insights Queries ──")

    try:
        paginator = logs_client.get_paginator("describe_query_definitions")
        queries = []
        for page in paginator.paginate():
            queries.extend(page.get("queryDefinitions", []))
    except Exception as e:
        print(f"  Could not fetch saved queries: {e}")
        return []

    hits = []
    for qd in queries:
        name = qd.get("name", "(unnamed)")
        query_string = qd.get("queryString", "")
        log_groups = qd.get("logGroupNames", [])

        # Check if any log group matches
        lg_match = False
        if not target_log_group and not service:
            lg_match = True
        else:
            for lg in log_groups:
                if log_group_matches(lg, service, target_log_group):
                    lg_match = True
                    break

        if not lg_match:
            continue

        matched, reason = query_matches(query_string, service, severity, keywords)
        if matched:
            hits.append({
                "type": "saved_query",
                "name": name,
                "log_groups": log_groups,
                "query": query_string[:300],
                "reason": reason,
            })

    if hits:
        for h in hits:
            print(f"  NOTICE   Saved Query: {h['name']}")
            print(f"           Log groups: {', '.join(h['log_groups'][:3])}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching saved queries found.")

    return hits

def scan_dashboards(cw_client, service, severity, keywords, target_log_group):
    """Scan CloudWatch dashboards for log widgets."""
    print("\n── CloudWatch Dashboards ──")

    try:
        paginator = cw_client.get_paginator("list_dashboards")
        dashboard_names = []
        for page in paginator.paginate():
            for db in page.get("DashboardEntries", []):
                dashboard_names.append(db.get("DashboardName", ""))
    except Exception as e:
        print(f"  Could not fetch dashboards: {e}")
        return []

    total = len(dashboard_names)
    print(f"  Scanning {total} dashboards...")

    hits = []
    for i, db_name in enumerate(dashboard_names):
        if (i + 1) % 50 == 0:
            print(f"  ... {i + 1}/{total}", file=sys.stderr)

        try:
            resp = cw_client.get_dashboard(DashboardName=db_name)
            body = json.loads(resp.get("DashboardBody", "{}"))
        except Exception:
            continue

        for widget in body.get("widgets", []):
            props = widget.get("properties", {})

            # Log Insights widgets have a "query" field
            query = props.get("query", "")
            # Also check view (logs view type)
            view = props.get("view", "")

            # Check log group references
            log_groups = props.get("logGroupNames", [])
            lg_match = False
            if not target_log_group and not service:
                lg_match = True
            else:
                for lg in log_groups:
                    if log_group_matches(lg, service, target_log_group):
                        lg_match = True
                        break

            if not lg_match or not query:
                continue

            matched, reason = query_matches(query, service, severity, keywords)
            if matched:
                hits.append({
                    "type": "dashboard",
                    "name": db_name,
                    "log_groups": log_groups[:3],
                    "query": query[:300],
                    "reason": reason,
                })
                break  # one match per dashboard

    if hits:
        for h in hits:
            print(f"  WARNING  Dashboard: {h['name']}")
            print(f"           Log groups: {', '.join(h['log_groups'])}")
            print(f"           Query: {h['query']}")
    else:
        print("  No matching dashboard widgets found.")

    return hits

# ── Report ──────────────────────────────────────────────────────

def print_report(all_hits, service, severity, keywords, target_log_group):
    print("\n" + "=" * 64)
    print("DEPENDENCY CHECK REPORT — CloudWatch")
    print("=" * 64)
    parts = []
    if service:
        parts.append(f"service={service}")
    if target_log_group:
        parts.append(f"log-group={target_log_group}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")
    print(f"  Pattern: {', '.join(parts)}")
    print()

    by_type = {}
    for h in all_hits:
        by_type.setdefault(h["type"], []).append(h)

    print(f"  Metric Filters:         {len(by_type.get('metric_filter', []))} references")
    print(f"  Alarms:                 {len(by_type.get('alarm', []))} references")
    print(f"  Subscription Filters:   {len(by_type.get('subscription_filter', []))} references")
    print(f"  Contributor Insights:   {len(by_type.get('contributor_insights', []))} references")
    print(f"  Saved Queries:          {len(by_type.get('saved_query', []))} references")
    print(f"  Dashboards:             {len(by_type.get('dashboard', []))} references")
    print()

    warnings = [h for h in all_hits if h["type"] in ("metric_filter", "alarm", "subscription_filter", "contributor_insights", "dashboard")]
    notices = [h for h in all_hits if h["type"] in ("saved_query",)]

    if warnings:
        names = []
        for h in warnings:
            if h["type"] == "metric_filter":
                names.append(f"metric filter \"{h['name']}\"")
            elif h["type"] == "alarm":
                names.append(f"alarm \"{h['name']}\"")
            elif h["type"] == "subscription_filter":
                names.append(f"subscription \"{h['name']}\"")
            elif h["type"] == "contributor_insights":
                names.append(f"Contributor Insights \"{h['name']}\"")
            elif h["type"] == "dashboard":
                names.append(f"dashboard \"{h['name']}\"")
        detail = ", ".join(names[:5])
        if len(names) > 5:
            detail += f", and {len(names) - 5} more"
        print(f"  !! This pattern is referenced by {len(warnings)} metric/alarm/subscription/dashboard dependencies.")
        print(f"     {detail}")
        print(f"     Filtering it WILL affect these. Review before proceeding.")
    elif notices:
        print(f"  ~  {len(notices)} low-priority references (saved queries).")
        print(f"     Filtering is likely safe, but review the items above.")
    else:
        print(f"  OK No downstream dependencies found. Safe to filter.")

    print()
    print("  Limitations: This scan checks query strings via keyword matching.")
    print("  It may miss indirect references (derived metrics, cross-account")
    print("  subscriptions). It may false-positive on short service names.")
    print("=" * 64)

# ── Main ────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Check CloudWatch for downstream dependencies on a log pattern.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --service payment-service --severity error
  %(prog)s --log-group /aws/ecs/otel-collector --severity debug
  %(prog)s --service otel-collector --keywords "exporter,batch"

AWS credentials are read from standard locations (env vars, ~/.aws/credentials, IAM role).

Required IAM permissions:
  logs:DescribeLogGroups, logs:DescribeMetricFilters, logs:DescribeQueryDefinitions,
  logs:DescribeSubscriptionFilters,
  cloudwatch:DescribeAlarms, cloudwatch:DescribeInsightRules,
  cloudwatch:ListDashboards, cloudwatch:GetDashboard
        """,
    )
    parser.add_argument("--service", default="", help="Service name to check (matches against log group names)")
    parser.add_argument("--log-group", default="", help="Specific log group name or prefix")
    parser.add_argument("--severity", default="", help="Severity level (error, warn, debug, fatal, etc.)")
    parser.add_argument("--keywords", default="", help="Comma-separated keywords from the log template")
    parser.add_argument("--region", default="", help="AWS region (default: from env or config)")
    parser.add_argument("--json", action="store_true", help="Output results as JSON")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    args = parser.parse_args()

    service = args.service
    severity = args.severity
    target_log_group = args.log_group
    keywords = [k.strip() for k in args.keywords.split(",") if k.strip()] if args.keywords else []

    if not service and not target_log_group:
        print("Error: At least one of --service or --log-group is required.", file=sys.stderr)
        sys.exit(1)

    if service and len(service) < 4:
        print(f"  Note: Short service name '{service}' may produce false positives.", file=sys.stderr)

    kwargs = {}
    if args.region:
        kwargs["region_name"] = args.region

    try:
        logs_client = boto3.client("logs", **kwargs)
        cw_client = boto3.client("cloudwatch", **kwargs)
    except Exception as e:
        print(f"Error creating AWS clients: {e}", file=sys.stderr)
        print("Ensure AWS credentials are configured (env vars, ~/.aws/credentials, or IAM role).", file=sys.stderr)
        sys.exit(1)

    parts = []
    if service:
        parts.append(f"service={service}")
    if target_log_group:
        parts.append(f"log-group={target_log_group}")
    if severity:
        parts.append(f"severity={severity}")
    if keywords:
        parts.append(f"keywords={','.join(keywords)}")

    print(f"Log10x SIEM Dependency Check — CloudWatch v{VERSION}")
    print(f"Checking: {', '.join(parts)}")

    all_hits = []
    all_hits.extend(scan_metric_filters(logs_client, cw_client, service, severity, keywords, target_log_group))
    all_hits.extend(scan_subscription_filters(logs_client, service, severity, keywords, target_log_group))
    matching_lgs = get_matching_log_groups(logs_client, service, target_log_group)
    all_hits.extend(scan_contributor_insights(cw_client, service, severity, keywords, target_log_group, matching_lgs))
    all_hits.extend(scan_saved_queries(logs_client, service, severity, keywords, target_log_group))
    all_hits.extend(scan_dashboards(cw_client, service, severity, keywords, target_log_group))

    if args.json:
        print(json.dumps({"version": VERSION, "service": service, "severity": severity, "keywords": keywords,
                          "log_group": target_log_group, "dependencies": all_hits}, indent=2))
    else:
        print_report(all_hits, service, severity, keywords, target_log_group)

if __name__ == "__main__":
    main()
