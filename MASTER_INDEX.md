# Pillar-22-HashiCorp-Vault-Secrets-Zero-Trust-Hardening — Master Index

| Subject | Code File | Linked Notes | Summary |
|---|---|---|---|
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_01_vault_nonroot_minimal_write_guard.py` | `Note 80 -> [1]` | Enforces non-root Vault execution (UID != 0) and read-only binary/config paths. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_02_vault_end_to_end_tls13_hsts_guard.py` | `Note 80 -> [1]` | Enforces end-to-end TLS 1.3, cluster mTLS, and HSTS headers. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_03_vault_disable_swap_coredump_mlock_guard.py` | `Note 80 -> [1]` | Enforces disabled swap and RLIMIT_CORE=0 core dump prevention. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_04_vault_single_tenancy_firewall_segmentation_guard.py` | `Note 80 -> [1]` | Enforces single-tenancy host isolation and default-deny firewall (ports 8200/8201). |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_05_vault_avoid_root_tokens_revocation_guard.py` | `Note 80 -> [1]` | Enforces zero standing root tokens after initial cluster bootstrap. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_06_vault_user_lockout_brute_force_guard.py` | `Note 80 -> [1]` | Enforces brute-force lockout policies on AppRole, LDAP, and userpass. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_07_vault_fail_closed_dual_audit_device_guard.py` | `Note 80 -> [1]` | Enforces >=2 fail-closed audit devices with log rotation and SIEM shipping. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_08_vault_disable_shell_history_stdin_secrets_guard.py` | `Note 80 -> [1]` | Enforces disabled shell history and standard input (stdin) secret injection. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_09_vault_ntp_clock_sync_upgrade_cadence_guard.py` | `Note 80 -> [1]` | Enforces NTP clock sync (=65536 nofile ulimits, and container IPC_LOCK. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_17_vault_raft_storage_partition_admin_namespace_guard.py` | `Note 80 -> [1]` | Enforces separate disk partitions for Raft storage and non-root administrative namespaces. |
| `Subject-01-Vault-Production-Hardening-Baseline-And-Extended` | `code_18_vault_deny_slash_templated_paths_proxy_guard.py` | `Note 80 -> [1]` | Enforces deny_slash_in_templated_paths=true, authenticated reverse proxy, and outbound proxy. |
