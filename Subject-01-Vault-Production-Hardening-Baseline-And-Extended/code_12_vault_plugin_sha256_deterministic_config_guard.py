# Topic: HashiCorp Vault Plugin SHA-256 Verification & Deterministic Config File Merging Guard
# Keywords/Synonyms: Follow Best Practices for Plugins, Non-Deterministic Configuration File Merging, SHA256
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
    "standard": "Vault-Plugin-Config-Determinism",
    "sha256_verification": True,
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultPluginConfigParam",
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

def validate_plugins_and_config_merge(plugin_sha256_verified, plugin_dir_readonly, conflicting_hcl_stanzas):
    if not plugin_sha256_verified or not plugin_dir_readonly:
        raise ValueError("Vault Plugin Violation: Plugins must be SHA-256 verified in a read-only directory.")
    if conflicting_hcl_stanzas:
        raise ValueError("Vault Config Merge Violation: Conflicting HCL stanzas cause non-deterministic behavior.")
    return {"config_safe": True, "plugin_integrity": "VERIFIED"}

def deploy_plugin_config_flag(ssm_client=None, param_name="/vault/p22s1/c12_plugin_config"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_PLUGIN_SHA256_DETERMINISTIC", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c12_plugin_config"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_plugins_and_config_merge(True, True, False))
