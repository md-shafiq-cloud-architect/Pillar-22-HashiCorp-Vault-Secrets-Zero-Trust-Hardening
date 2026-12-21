![Hardened](https://img.shields.io/badge/HARDENED_%26_VERIFIED-100%25-brightgreen?style=for-the-badge) ![Failed](https://img.shields.io/badge/VULNERABLE_%2F_FAILED-0-success?style=for-the-badge) ![Guards](https://img.shields.io/badge/1419_GUARDS-VERIFIED-blue?style=for-the-badge) ![Watchdog](https://img.shields.io/badge/WATCHDOG_BOT_v4.0-ACTIVE-critical?style=for-the-badge)

---

# Subject-01-Vault-Production-Hardening-Baseline-And-Extended

**Source:** `Note 80 (HashiCorp Vault Production Hardening Guide — Baseline & Extended)` | **Linked Notes:** `[1]`

## Architect X-Ray & Control Manual

### `code_01_vault_nonroot_minimal_write_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces non-root Vault execution (UID != 0) and read-only binary/config paths.
- **Trade-offs & Q&A:** Trade-off: Blocks OS root privilege escalation. Q1: Run Vault as root? Never.
- **Controls:** Run: deploy_nonroot_guard_flag() | Stop: cleanup_resources()

### `code_02_vault_end_to_end_tls13_hsts_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces end-to-end TLS 1.3, cluster mTLS, and HSTS headers.
- **Trade-offs & Q&A:** Trade-off: Drops legacy TLS 1.2 clients. Q1: Minimum TLS? TLS 1.3.
- **Controls:** Run: deploy_tls13_guard_flag() | Stop: cleanup_resources()

### `code_03_vault_disable_swap_coredump_mlock_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces disabled swap and RLIMIT_CORE=0 core dump prevention.
- **Trade-offs & Q&A:** Trade-off: Keeps unencrypted RAM secrets off disk. Q1: Core dump limit? 0.
- **Controls:** Run: deploy_memory_hardening_flag() | Stop: cleanup_resources()

### `code_04_vault_single_tenancy_firewall_segmentation_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces single-tenancy host isolation and default-deny firewall (ports 8200/8201).
- **Trade-offs & Q&A:** Trade-off: Dedicated host cost vs zero noisy-neighbor exposure. Q1: Allowed ports? 8200 & 8201.
- **Controls:** Run: deploy_tenancy_firewall_flag() | Stop: cleanup_resources()

### `code_05_vault_avoid_root_tokens_revocation_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces zero standing root tokens after initial cluster bootstrap.
- **Trade-offs & Q&A:** Trade-off: Uses on-demand recovery keys for emergencies. Q1: Keep root token? Revoke after setup.
- **Controls:** Run: deploy_root_token_guard_flag() | Stop: cleanup_resources()

### `code_06_vault_user_lockout_brute_force_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces brute-force lockout policies on AppRole, LDAP, and userpass.
- **Trade-offs & Q&A:** Trade-off: Blocks credential stuffing after <=5 failures. Q1: Covered methods? AppRole, LDAP, userpass.
- **Controls:** Run: deploy_user_lockout_flag() | Stop: cleanup_resources()

### `code_07_vault_fail_closed_dual_audit_device_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces >=2 fail-closed audit devices with log rotation and SIEM shipping.
- **Trade-offs & Q&A:** Trade-off: Halts traffic if all audit sinks fail. Q1: Why dual devices? Fail-closed resilience.
- **Controls:** Run: deploy_audit_device_flag() | Stop: cleanup_resources()

### `code_08_vault_disable_shell_history_stdin_secrets_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces disabled shell history and standard input (stdin) secret injection.
- **Trade-offs & Q&A:** Trade-off: Eliminates ps/history token leaks. Q1: CLI secret input? Via stdin (-).
- **Controls:** Run: deploy_cli_hygiene_flag() | Stop: cleanup_resources()

### `code_09_vault_ntp_clock_sync_upgrade_cadence_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces NTP clock sync (=65536 nofile ulimits, and container IPC_LOCK.
- **Trade-offs & Q&A:** Trade-off: Replace-not-patch deployment pipeline. Q1: Upgrade model? Immutable.
- **Controls:** Run: deploy_immutable_ulimit_flag() | Stop: cleanup_resources()

### `code_17_vault_raft_storage_partition_admin_namespace_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces separate disk partitions for Raft storage and non-root administrative namespaces.
- **Trade-offs & Q&A:** Trade-off: Isolates disk exhaustion and root namespace blast radius. Q1: Admin namespace? Non-root.
- **Controls:** Run: deploy_raft_namespace_flag() | Stop: cleanup_resources()

### `code_18_vault_deny_slash_templated_paths_proxy_guard.py`
- **Linked Notes:** `Subject-01 (Note 80) -> Notes [1]`
- **X-Ray:** Enforces deny_slash_in_templated_paths=true, authenticated reverse proxy, and outbound proxy.
- **Trade-offs & Q&A:** Trade-off: Blocks path-traversal wildcard injection in ACL templates. Q1: deny_slash_in_templated_paths? True.
- **Controls:** Run: deploy_deny_slash_proxy_flag() | Stop: cleanup_resources()
