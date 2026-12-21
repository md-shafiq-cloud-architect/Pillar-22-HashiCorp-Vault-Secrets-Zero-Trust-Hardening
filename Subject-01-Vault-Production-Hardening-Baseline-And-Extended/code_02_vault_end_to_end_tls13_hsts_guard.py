# Topic: HashiCorp Vault End-to-End TLS 1.3, HSTS & Modern Cipher Suite Hardening Guard
# Keywords/Synonyms: End-to-End TLS, TLS 1.3 Only, HSTS Header, Safest Algorithms Available, Vault Listener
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
    "standard": "Vault-TLS13-HSTS-Hardening",
    "min_tls_version": "tls13",
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultTLS13HardeningParam",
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

def validate_vault_tls_listener(tls_disabled, tls_min_version, hsts_enabled, cluster_tls_enabled):
    if tls_disabled or str(tls_min_version).lower() != "tls13" or not hsts_enabled or not cluster_tls_enabled:
        raise ValueError("Vault TLS Violation: End-to-end TLS 1.3, cluster TLS, and HSTS are mandatory.")
    return {"tls_version": "TLSv1.3", "hsts": True, "end_to_end": True}

def deploy_tls13_guard_flag(ssm_client=None, param_name="/vault/p22s1/c02_tls13_hsts"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_E2E_TLS13_HSTS_LOCKED", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c02_tls13_hsts"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_vault_tls_listener(False, "tls13", True, True))
