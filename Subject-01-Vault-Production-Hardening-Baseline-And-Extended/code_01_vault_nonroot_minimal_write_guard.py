# Topic: HashiCorp Vault Non-Root Execution & Minimal Write Privileges Hardening Guard
# Keywords/Synonyms: Do Not Run As Root, Minimal Write Privileges, Vault Service Account, Least Privilege Filesystem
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
    "standard": "HashiCorp-Vault-Production-Hardening",
    "pillar": "Pillar-22-HashiCorp-Vault-Secrets-Zero-Trust-Hardening",
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultNonRootHardeningParam",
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

def validate_vault_process_privileges(run_uid, binary_writable_by_vault, config_writable_by_vault):
    if run_uid == 0:
        raise ValueError("Vault Baseline Violation: Vault daemon must never run as root (UID 0).")
    if binary_writable_by_vault or config_writable_by_vault:
        raise ValueError("Vault Baseline Violation: Vault binary and config paths must be read-only to service user.")
    return {"service_uid": run_uid, "privilege_hardened": True}

def deploy_nonroot_guard_flag(ssm_client=None, param_name="/vault/p22s1/c01_nonroot_guard"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_NONROOT_READONLY_BIN_LOCK", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c01_nonroot_guard"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_vault_process_privileges(1001, False, False))
