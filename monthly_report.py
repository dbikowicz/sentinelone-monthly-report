import os
import requests
import json
from datetime import datetime, timedelta, timezone
import boto3
from botocore.exceptions import ClientError

# Configuration
# Set these in your environment or a .env file (see .env.example)
BASE_URL        = os.environ.get("S1_BASE_URL", "https://<your-instance>.sentinelone.net")
SECRET_NAME     = os.environ.get("AWS_SECRET_NAME", "your-secret-name")
SECRET_KEY      = os.environ.get("AWS_SECRET_KEY", "your-secret-key")
AWS_REGION      = os.environ.get("AWS_REGION", "us-east-1")
S3_BUCKET       = os.environ.get("S3_BUCKET", "your-s3-bucket-name")

# Date helpers
today                    = datetime.now(timezone.utc).date()
last_day_previous_month  = today.replace(day=1) - timedelta(days=1)
first_day_previous_month = last_day_previous_month.replace(day=1)


# Secrets
def get_secret() -> str:
    """
    Retrieves the SentinelOne API key from AWS Secrets Manager.
    Requires appropriate IAM permissions for secretsmanager:GetSecretValue.
    """
    session = boto3.session.Session()
    client  = session.client(service_name="secretsmanager", region_name=AWS_REGION)

    try:
        response = client.get_secret_value(SecretId=SECRET_NAME)
    except ClientError as e:
        raise e

    key_data = json.loads(response["SecretString"])
    return key_data[SECRET_KEY]


# Helpers
def check_if_expired(expiration_date: str, current_date) -> bool:
    """
    Returns True if the expiration_date is in the past relative to current_date.

    Args:
        expiration_date: ISO format string, e.g. "2023-12-31T23:59:59Z"
        current_date:    Timezone-aware datetime object
    """
    exp = datetime.fromisoformat(expiration_date.replace("Z", "+00:00"))
    return exp < current_date


def _auth_headers(api_key: str) -> dict:
    return {
        "Authorization": f"ApiToken {api_key}",
        "Content-Type": "application/json",
    }


# API functions
def get_sites(api_key: str, current_time) -> tuple[dict, dict]:
    """
    Queries all active sites and returns site ID mapping and basic license info.

    Args:
        api_key:      SentinelOne API key with admin permissions
        current_time: Timezone-aware datetime used to filter expired sites

    Returns:
        Tuple of:
          - site_ids  {site_name: site_id}
          - site_info {site_name: {total devices, total licences}}
    """
    url     = f"{BASE_URL}/web/api/v2.1/sites"
    headers = _auth_headers(api_key)

    site_ids = {}
    site_info = {}
    cursor = ""

    while True:
        try:
            params   = {"limit": 100, "cursor": cursor}
            response = requests.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            for site in data["data"]["sites"]:
                if check_if_expired(site["expiration"], current_time):
                    print(f"Skipping expired site: {site['name']} (expired {site['expiration']})")
                    continue
                name = site["name"]
                site_ids[name]  = site["id"]
                site_info[name] = {
                    "total devices":  site["activeLicenses"],
                    "total licences": site["totalLicenses"],
                }

            next_cursor = data.get("pagination", {}).get("nextCursor")
            if next_cursor:
                cursor = next_cursor
            else:
                print(f"Queried {len(site_info)} active sites.")
                return site_ids, site_info

        except requests.exceptions.HTTPError as e:
            print(f"HTTP error querying sites: {response.status_code} - {e}")
            raise
        except Exception as e:
            print(f"Error querying sites: {e}")
            raise


def get_device_info(api_key: str, site_id: str) -> tuple[int, int, int, dict]:
    """
    Returns device health metrics for a given site.

    Counts:
      - issues_count:              Devices needing user action or missing permissions
      - infected_count:            Devices marked as infected
      - full_file_protection_count: Devices in full protect mode
      - groups:                    Device count per group name

    Args:
        api_key: SentinelOne API key
        site_id: SentinelOne site ID
    """
    url     = f"{BASE_URL}/web/api/v2.1/agents?siteIds={site_id}"
    headers = _auth_headers(api_key)

    issues_count               = 0
    infected_count             = 0
    full_file_protection_count = 0
    groups                     = {}
    cursor                     = ""

    while True:
        try:
            params   = {"limit": 700, "cursor": cursor}
            response = requests.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            for device in data["data"]:
                actions_needed = device.get("userActionsNeeded", [])
                ignorable      = {"ne_not_running", "ne_cf_not_active"}
                if any(a not in ignorable for a in actions_needed):
                    issues_count += 1
                if device.get("missingPermissions"):
                    issues_count += 1
                if device.get("infected"):
                    infected_count += 1

                if device["mitigationMode"] == "protect" and device["mitigationModeSuspicious"] == "protect":
                    full_file_protection_count += 1

                group = device.get("groupName", "Unknown")
                groups[group] = groups.get(group, 0) + 1

            next_cursor = data.get("pagination", {}).get("nextCursor")
            if next_cursor:
                cursor = next_cursor
            else:
                return issues_count, infected_count, full_file_protection_count, groups

        except requests.exceptions.HTTPError as e:
            print(f"HTTP error querying device info: {response.status_code} - {e}")
            raise
        except Exception as e:
            print(f"Error querying device info: {e}")
            raise


def get_decommissioned_devices(api_key: str, site_id: str) -> int:
    """
    Returns the count of decommissioned devices for a given site.

    Args:
        api_key: SentinelOne API key
        site_id: SentinelOne site ID
    """
    url     = f"{BASE_URL}/web/api/v2.1/agents?siteIds={site_id}"
    headers = _auth_headers(api_key)

    decommissioned_count = 0
    cursor               = ""

    while True:
        try:
            params   = {"limit": 700, "isDecommissioned": True, "cursor": cursor}
            response = requests.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            decommissioned_count += len(data["data"])

            next_cursor = data.get("pagination", {}).get("nextCursor")
            if next_cursor:
                cursor = next_cursor
            else:
                return decommissioned_count

        except requests.exceptions.HTTPError as e:
            print(f"HTTP error querying decommissioned devices: {response.status_code} - {e}")
            raise
        except Exception as e:
            print(f"Error querying decommissioned devices: {e}")
            raise


def get_incidents(api_key: str, site_id: str, start_date: str, end_date: str) -> tuple[int, int, list]:
    """
    Returns threat/incident counts for a site over a given date range.

    Args:
        api_key:    SentinelOne API key
        site_id:    SentinelOne site ID
        start_date: Range start in "YYYY-MM-DDT00:00:00.000Z" format
        end_date:   Range end   in "YYYY-MM-DDT23:59:59.999Z" format

    Returns:
        Tuple of (mitigated_count, not_mitigated_count, threat_info_list)
    """
    url     = f"{BASE_URL}/web/api/v2.1/threats"
    headers = _auth_headers(api_key)

    mitigated_count     = 0
    not_mitigated_count = 0
    threats             = []
    cursor              = ""

    while True:
        try:
            params = {
                "limit":          500,
                "cursor":         cursor,
                "createdAt__gte": start_date,
                "createdAt__lte": end_date,
                "siteIds":        [site_id],
            }
            print("Querying threat info...")
            response = requests.get(url, headers=headers, params=params)
            response.raise_for_status()
            data = response.json()

            for threat in data["data"]:
                info   = threat["threatInfo"]
                status = info["mitigationStatus"]
                threats.append(info)
                if status in ("mitigated", "marked_as_benign"):
                    mitigated_count += 1
                else:
                    not_mitigated_count += 1

            next_cursor = data.get("pagination", {}).get("nextCursor")
            if next_cursor:
                cursor = next_cursor
            else:
                return mitigated_count, not_mitigated_count, threats

        except requests.exceptions.HTTPError as e:
            print(f"HTTP error querying incidents: {response.status_code} - {e}")
            raise
        except Exception as e:
            print(f"Error querying incidents: {e}")
            raise


# S3 upload
def upload_json_to_s3(data: dict, bucket_name: str, file_key: str) -> None:
    """
    Uploads a dictionary as a JSON file to an S3 bucket.

    Args:
        data:        Python dict to serialize and upload
        bucket_name: Target S3 bucket name
        file_key:    S3 object key, e.g. "reports/012025.json"
    """
    s3_client = boto3.client("s3")
    try:
        response = s3_client.put_object(
            Bucket=bucket_name,
            Key=file_key,
            Body=json.dumps(data, indent=4),
            ContentType="application/json",
        )
        status = response["ResponseMetadata"]["HTTPStatusCode"]
        if status == 200:
            print(f"Successfully uploaded {file_key} to s3://{bucket_name}")
        else:
            print(f"Unexpected status uploading to S3: {status}")
    except Exception as e:
        print(f"Error uploading to S3: {e}")
        raise


# Main
def main():
    api_key = get_secret()

    start_date = str(first_day_previous_month) + "T00:00:00.000Z"
    end_date   = str(last_day_previous_month)  + "T23:59:59.999Z"
    now        = datetime.now(timezone.utc)

    print(f"Reporting period: {start_date} → {end_date}\n")

    site_ids, site_info = get_sites(api_key, now)

    for name, site_id in site_ids.items():
        print(f"Querying data for: {name}")

        print("  Querying device info...")
        issues, infected, ffp, groups = get_device_info(api_key, site_id)
        decomm                        = get_decommissioned_devices(api_key, site_id)

        site_info[name]["issues_count"]                = issues
        site_info[name]["decommissioned_count"]        = decomm
        site_info[name]["infected_count"]              = infected
        site_info[name]["full_file_protection_count"]  = ffp
        site_info[name]["groups"]                      = groups

        print("  Querying incident data...")
        mitigated, not_mitigated, threat_info = get_incidents(api_key, site_id, start_date, end_date)
        site_info[name]["mitigated_incidents"]     = mitigated
        site_info[name]["not_mitigated_incidents"] = not_mitigated
        site_info[name]["threat_info"]             = threat_info

        print(f"  Done.\n")

    # Build filename from reporting month, e.g. "012025.json"
    filename = start_date[5:7] + start_date[0:4] + ".json"

    # Save locally
    with open(filename, "w") as f:
        json.dump(site_info, f, indent=4)
    print(f"Report saved locally: {filename}")

    # Upload to S3
    upload_json_to_s3(site_info, S3_BUCKET, filename)


if __name__ == "__main__":
    main()
