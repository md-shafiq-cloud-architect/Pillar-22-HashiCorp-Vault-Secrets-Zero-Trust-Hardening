# Topic: HashiCorp Vault Disable Swap, Disable Core Dumps (RLIMIT_CORE=0) & Memory Mlock Guard
# Keywords/Synonyms: Disable Swap, Disable Core Dumps, RLIMIT_CORE 0, LimitCORE=0, disable_mlock Integrated Storage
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
    "standard": "Vault-Memory-Protection",
    "rlimit_core": 0,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultMemoryHardeningParam",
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

def validate_vault_memory_hardening(swap_enabled, core_dump_limit, is_raft_integrated, swap_encrypted):
    if core_dump_limit != 0:
        raise ValueError("Vault Memory Violation: Core dumps must be disabled (RLIMIT_CORE=0 / LimitCORE=0).")
    if swap_enabled and not (is_raft_integrated and swap_encrypted):
        raise ValueError("Vault Memory Violation: Swap must be disabled (or encrypted if Raft disable_mlock used).")
    return {"core_dumps": "DISABLED", "memory_hardened": True}

def deploy_memory_hardening_flag(ssm_client=None, param_name="/vault/p22s1/c03_memory_mlock"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_NO_SWAP_NO_COREDUMP", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c03_memory_mlock"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_vault_memory_hardening(False, 0, False, False))
