# Topic: HashiCorp Vault NTP Clock Synchronization & Frequent Patch Upgrade Cadence Guard
# Keywords/Synonyms: Synchronize Clocks NTP, Keep a Frequent Upgrade Cadence, Lease TTL Drift, CVE Patch SLA
# Cloud, Pillar & Subject: AWS | Pillar-22-HashiCorp-Vault-Hardening | Subject-01-Vault-Production-Hardening
# Linked Notes: Subject-01 (Note 80) -> Notes [1]

HARDENING_STANDARD = "HashiCorp-Vault-Production-Hardening-2026"
VERIFICATION_ENVELOPE = {
    "zero_trust_account_lock": True,
    "fail_closed_audit": True
}

def get_verification_envelope():
    return dict(VERIFICATION_ENVELOPE)


import boto3
from botocore.exceptions import ClientError

EXPECTED_ACCOUNT_ID = "123456789012"
DEFAULT_REGION = "us-east-1"
AUDIT_METADATA = {
    "standard": "Vault-NTP-Patch-Cadence",
    "max_clock_skew_ms": 50,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultNTPUpgradeCadenceParam",
            "Effect": "Allow",
            "Action": ["ssm:PutParameter", "ssm:DeleteParameter", "ssm:DescribeParameters"],
            "Resource": "*"
        }
    ]
}

def get_audit_metadata():
    return dict(AUDIT_METADATA)

def verify_account_lock(sts_client=None):
    client = sts_client or boto3.client("sts", region_name=DEFAULT_REGION)
    identity = client.get_caller_identity()
    if identity.get("Account") != EXPECTED_ACCOUNT_ID:
        raise PermissionError("Account lock mismatch: unauthorized AWS account.")
    return True

def validate_ntp_and_upgrade_cadence(ntp_synced, clock_skew_ms, days_since_last_upgrade):
    if not ntp_synced or abs(clock_skew_ms) > 50:
        raise ValueError("Vault Clock Sync Violation: NTP synchronization within 50ms required for lease/cert validity.")
    if days_since_last_upgrade > 90:
        raise ValueError("Vault Upgrade Cadence Violation: Vault binary exceeds 90-day security upgrade window.")
    return {"ntp_skew_ms": clock_skew_ms, "upgrade_compliant": True}

def deploy_ntp_upgrade_flag(ssm_client=None, param_name="/vault/p22s1/c09_ntp_upgrade"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_NTP_50MS_90D_UPGRADE", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c09_ntp_upgrade"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_ntp_and_upgrade_cadence(True, 8, 25))
