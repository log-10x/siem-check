# SIEM Dependency Check

Check if your SIEM has downstream dependencies on a log pattern **before** you filter it.

These scripts query your SIEM's configuration APIs (read-only) and report which monitors, alerts, dashboards, saved searches, and other artifacts reference a specific service + severity combination. If the report says "OK — Safe to filter," you can proceed with confidence.

No data is sent anywhere. Everything runs locally.

## Supported SIEMs

| SIEM | Script | Dependencies |
|------|--------|-------------|
| **Datadog** | `siem-check-datadog.py` | None (stdlib only) |
| **Splunk** | `siem-check-splunk.py` | None (stdlib only) |
| **Elasticsearch / Kibana** | `siem-check-elasticsearch.py` | None (stdlib only) |
| **AWS CloudWatch** | `siem-check-cloudwatch.py` | `boto3` |

## Quick Start

### Datadog

```bash
curl -O https://dl.log10x.com/siem-check/siem-check-datadog.py

export DD_API_KEY="your-api-key"
export DD_APP_KEY="your-application-key"

python3 siem-check-datadog.py --service payment-service --severity error
```

### Splunk

```bash
curl -O https://dl.log10x.com/siem-check/siem-check-splunk.py

export SPLUNK_URL="https://your-splunk:8089"
export SPLUNK_TOKEN="your-bearer-token"

python3 siem-check-splunk.py --service payment-service --severity error
```

### Elasticsearch / Kibana

```bash
curl -O https://dl.log10x.com/siem-check/siem-check-elasticsearch.py

export ES_URL="https://your-elasticsearch:9200"
export ES_API_KEY="your-base64-api-key"

python3 siem-check-elasticsearch.py --service payment-service --severity error
```

### AWS CloudWatch

```bash
curl -O https://dl.log10x.com/siem-check/siem-check-cloudwatch.py
pip3 install boto3

# AWS credentials from env, ~/.aws/credentials, or IAM role
python3 siem-check-cloudwatch.py --service payment-service --severity error
```

## Verify Integrity

```bash
curl -O https://dl.log10x.com/siem-check/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

Or verify from this repo:

```bash
sha256sum -c SHA256SUMS --ignore-missing
```

## What Each Script Checks

### Datadog
- Monitors and alerts (log alerts, composite monitors)
- Log-based custom metrics
- Dashboard widgets (log queries)
- SLOs (log-based SLIs)
- Saved views
- Log pipelines (processors, filters)

### Splunk
- Saved searches, alerts, and scheduled searches
- Correlation searches (Enterprise Security)
- Dashboard panels (Simple XML and Dashboard Studio)
- Data models and accelerated data models
- Event types

### Elasticsearch / Kibana
- Kibana saved searches, visualizations, and dashboards
- Watcher watches
- Kibana alerting rules (log threshold, ES query)
- Elastic Security detection rules
- Transforms
- ML anomaly detection jobs and datafeeds

### AWS CloudWatch
- Metric filters on log groups (and alarms on those metrics)
- Subscription filters (Lambda, Kinesis, Firehose)
- Contributor Insights rules
- Saved Logs Insights queries
- Dashboard widgets with log queries

## Common Options

| Flag | Description |
|------|-------------|
| `--service` | Service name to check |
| `--severity` | Severity level (`error`, `warn`, `debug`, `fatal`, etc.) |
| `--keywords` | Comma-separated keywords from the log template |
| `--json` | Output results as JSON (for automation) |
| `--skip-dashboards` | Skip dashboard scan (faster) |
| `--version` | Print version and exit |

### SIEM-specific options

| Flag | Script | Description |
|------|--------|-------------|
| `--site` | Datadog | Datadog site (`datadoghq.eu`, `ddog-gov.com`) |
| `--index` | Splunk, ES | Index name or pattern |
| `--sourcetype` | Splunk | Splunk sourcetype |
| `--log-group` | CloudWatch | Log group name or prefix |
| `--region` | CloudWatch | AWS region |
| `--no-verify-ssl` | Splunk, ES | Skip SSL verification (self-signed certs) |

## Required Permissions

All scripts use **read-only** access. No data is modified.

### Datadog
API Key + Application Key with default read access. Create an Application Key at Organization Settings > Application Keys.

### Splunk
Bearer token with `user` role. Create at Settings > Tokens. Minimum capabilities: `list_search`, `get_metadata`.

### Elasticsearch / Kibana
API key or basic auth with read access to `.kibana*` indices and `monitor_watcher` cluster privilege. For security detection rules: `manage_security` privilege.

### AWS CloudWatch
IAM permissions:
```
logs:DescribeLogGroups
logs:DescribeMetricFilters
logs:DescribeQueryDefinitions
logs:DescribeSubscriptionFilters
cloudwatch:DescribeAlarms
cloudwatch:DescribeInsightRules
cloudwatch:ListDashboards
cloudwatch:GetDashboard
```

## How Matching Works

The scripts use **Strategy B+** matching:

1. Extract service name, severity, and keywords from your input
2. Fetch all configuration objects from the SIEM API
3. For each object's query string, check for service match using **word boundaries** (not bare substrings)
4. Skip **negated** matches (e.g., `NOT service:foo`)
5. Cross-reference severity using a mapping table that covers aliases (`error` matches `err`, `erro`; `critical` matches `crit`, `fatal`, `panic`, `emergency`)

### Limitations

- Cannot resolve indirect references: Splunk macros/lookups, Datadog facets/tags, Elasticsearch runtime fields/enrich policies, CloudWatch derived metrics
- Cannot detect ad-hoc searches (an SRE who manually searches for this pattern during incidents leaves no API trace)
- Short service names (< 4 characters) may produce false positives — a warning is printed
- Dashboard scans require N+1 API calls and may take 1-2 minutes for large organizations

These limitations are printed in every report footer.

## Example Output

```
Log10x SIEM Dependency Check — Datadog v1.1.0
Checking: service=payment-service, severity=error

── Monitors / Alerts ──
  WARNING  Monitor #12345: Payment Error Rate > 5%
           Type: log alert
           Query: logs("service:payment-service status:error").index("*").rollup("count").by("env").last("5m") > 100
           Match: service + severity match

── Log-Based Metrics ──
  No matching log-based metrics found.

── Dashboards ──
  Scanning 142 dashboards...
  WARNING  Dashboard: Payment Service Overview
           ID: abc-def-123
           Query: service:payment-service status:error
           Match: service + severity match

── SLOs ──
  No matching SLOs found.

── Saved Views ��─
  No matching saved views found.

── Log Pipelines ──
  NOTICE   Pipeline: Payment Service Parser > Grok Parser
           Filter: service:payment-service
           Note: Filtering this pattern may affect pipeline processing.

================================================================
DEPENDENCY CHECK REPORT — Datadog
================================================================
  Pattern: service=payment-service, severity=error

  Monitors/Alerts:   1 references
  Log-based Metrics: 0 references
  Dashboards:        1 references
  SLOs:              0 references
  Saved Views:       0 references
  Log Pipelines:     1 references

  !! This pattern is referenced by 2 alert/metric/dashboard/SLO dependencies.
     monitor "Payment Error Rate > 5%", dashboard "Payment Service Overview"
     Filtering it WILL affect these. Review before proceeding.

  Limitations: This scan checks query strings via keyword matching.
  It may miss indirect references (tags, facets, derived metrics).
  It may false-positive on short service names or common terms.
================================================================
```

## About

Built by [Log10x](https://www.log10x.com) to help teams safely filter log patterns without breaking downstream dependencies.

## License

Apache License 2.0. See [LICENSE](LICENSE).
