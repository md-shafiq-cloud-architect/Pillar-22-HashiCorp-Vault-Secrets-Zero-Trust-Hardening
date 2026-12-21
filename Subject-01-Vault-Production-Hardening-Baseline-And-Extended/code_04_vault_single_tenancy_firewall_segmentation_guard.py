# Topic: HashiCorp Vault Single Tenancy Isolation & Strict Network Firewall Traffic Segmentation Guard
# Keywords/Synonyms: Use Single Tenancy, Bare Metal Isolation, Firewall Traffic Rules, Ports 8200 8201 Only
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
    "standard": "Vault-Single-Tenancy-Firewall",
    "allowed_ports": [8200, 8201],
    "zero_trust_account_lock": True
}
LEAST_PRIVILEGE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "VaultTenancyFirewallParam",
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

def validate_tenancy_and_firewall(co_located_apps_count, open_ports, default_deny_ingress):
    if co_located_apps_count > 0:
        raise ValueError("Vault Single-Tenancy Violation: No co-located applications allowed on Vault host.")
    if not default_deny_ingress or not set(open_ports).issubset({8200, 8201}):
        raise ValueError("Vault Firewall Violation: Only ports 8200/8201 permitted with default-deny firewall.")
    return {"single_tenancy": True, "open_ports": sorted(open_ports)}

def deploy_tenancy_firewall_flag(ssm_client=None, param_name="/vault/p22s1/c04_tenancy_firewall"):
    verify_account_lock()
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        paginator = ssm.get_paginator("describe_parameters")
        existing = [p["Name"] for page in paginator.paginate() for p in page.get("Parameters", [])]
        if param_name not in existing:
            ssm.put_parameter(Name=param_name, Value="VAULT_SINGLE_TENANT_FIREWALL", Type="String", Overwrite=True)
        return {"parameter": param_name, "status": "ACTIVE"}
    except ClientError as exc:
        raise RuntimeError(f"SSM failed: {exc.response['Error']['Code']}") from exc

def cleanup_resources(ssm_client=None, param_name="/vault/p22s1/c04_tenancy_firewall"):
    ssm = ssm_client or boto3.client("ssm", region_name=DEFAULT_REGION)
    try:
        ssm.delete_parameter(Name=param_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise
    return True

if __name__ == "__main__":
    print(validate_tenancy_and_firewall(0, [8200, 8201], True))
