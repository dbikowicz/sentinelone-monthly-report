# SentinelOne Monthly Report Aggregator

A Python script that pulls endpoint security data from the SentinelOne API across all managed sites and stores a structured monthly snapshot to AWS S3 as JSON.

Built to eliminate manual monthly reporting — aggregates device health, threat/incident data, and license utilization in a single automated run.

---

## What it does

For each active SentinelOne site (skipping expired licenses), the script collects:

- **Device health** — issues needing attention, infected devices, decommissioned agents
- **Full File Protection coverage** — devices running in full protect mode
- **Group breakdown** — device count per group
- **Threat/incident data** — mitigated vs. unmitigated incidents over the previous calendar month

All data is serialized to JSON and uploaded to S3 under a filename like `012025.json` (MMYYYY format).

---

## Requirements

- Python 3.10+
- A SentinelOne API key with admin permissions
- AWS credentials configured with access to:
  - `secretsmanager:GetSecretValue` on your secret
  - `s3:PutObject` on your target bucket

Install dependencies:

```bash
pip install -r requirements.txt
```

---

## Setup

1. Copy `.env.example` to `.env` and fill in your values:

```bash
cp .env.example .env
```

2. Set environment variables (or load via your preferred method):

| Variable | Description |
|---|---|
| `S1_BASE_URL` | Your SentinelOne instance URL |
| `AWS_SECRET_NAME` | Secrets Manager secret name holding the API key |
| `AWS_SECRET_KEY` | Key within the secret JSON |
| `AWS_REGION` | AWS region for Secrets Manager |
| `S3_BUCKET` | S3 bucket to upload reports to |

3. Run:

```bash
python monthly_report.py
```

---

## Example output structure

```json
{
    "Example Client": {
        "total devices": 120,
        "total licences": 150,
        "issues_count": 3,
        "decommissioned_count": 7,
        "infected_count": 0,
        "full_file_protection_count": 117,
        "groups": {
            "Workstations": 95,
            "Servers": 25
        },
        "mitigated_incidents": 12,
        "not_mitigated_incidents": 0,
        "threat_info": [...]
    }
}
```

---

## Notes

- API key is retrieved from AWS Secrets Manager — no credentials are hardcoded
- The `.gitignore` excludes `.env` and all `*.json` output files
- Pagination is handled automatically for all endpoints
- Script targets the previous calendar month automatically on each run
