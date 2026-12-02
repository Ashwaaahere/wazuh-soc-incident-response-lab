# Detection Engineering Inventory

This document summarizes the **six custom Wazuh rules developed and tested during the lab**, and records the exact distinction between observed alerts and intended custom detections.

> **Source-code status:** The [sanitized XML](local_rules.xml) is available in this repository and contains the six security detection rules exported from `/var/ossec/etc/rules/local_rules.xml` on the SOC VM. The lab-only Windows test rule 100777 and example comments were omitted; detection logic was retained. This page documents observed behavior and test outcomes separately from the source.

| Custom rule | Purpose | Observed severity | ATT&CK mapping | Practical limitation |
| --- | --- | --- | --- | --- |
| `100101` | Correlate repeated SSH invalid-user events from the same source IP in a 60-second window | Level 8 | T1110 | Frequency counts ingested **records**, not intrinsically unique connections; duplicate sources initially inflated the count |
| `100102` | Detect privileged `passwd -S` password-status inspection | Level 5 | Not asserted | Administrative visibility; does **not** establish privilege escalation |
| `100103` | Detect encoded PowerShell command execution | Level 7 | T1059.001 | Fired during an earlier cmd-parent test; **built-in 92057** fired in the Week 4 PowerShell-parent scenario |
| `100104` | Detect changes to Windows Run-key values (Sysmon Event 13) | Level 8 | T1547.001 | Benign startup updates, including a separate Microsoft Edge event, can match |
| `100105` | Detect file added/modified under `/etc/cron.d` with Wazuh real-time FIM | Level 8 | T1053.003 | No proof a Cron job ran; tested artifact was commented out |
| `100106` | Detect file added/modified under `/etc/systemd/system` with Wazuh real-time FIM | Level 8 | T1543.002 | No proof service was started or enabled; test unit remained static/inactive |

## Case-to-rule mapping

| Lab case | Alert actually observed | Evidence |
| --- | --- | --- |
| [IR-LAB-003 SSH](../investigations/IR-LAB-003-ssh-bruteforce.md) | Custom `100101` and built-in `5710` / `5712` | [Original alert](../evidence/screenshots/IR-LAB-003/IR-LAB-003-alert-correlation-redacted.png) · [Post-tuning result](../evidence/screenshots/IR-LAB-003/IR-LAB-003-post-tuning-correlation-redacted.png) |
| [IR-LAB-004 Linux persistence locations](../investigations/IR-LAB-004-linux-persistence.md) | Custom `100105` and `100106` | [Cron FIM](../evidence/screenshots/IR-LAB-004/IR-LAB-004-cron-fim-redacted.png) · [systemd FIM](../evidence/screenshots/IR-LAB-004/IR-LAB-004-systemd-fim-redacted.png) |
| [IR-LAB-005 Windows](../investigations/IR-LAB-005-windows-persistence.md) | Built-in `92057`, custom `100104` | [PowerShell](../evidence/screenshots/IR-LAB-005/IR-LAB-005-powershell-rule-redacted.png) · [Run key](../evidence/screenshots/IR-LAB-005/IR-LAB-005-registry-rule-redacted.png) |

## SSH duplication and the measurable tuning result

**Original November 29 alert:** the custom frequency-five rule fired on the **third distinct** SSH connection in the rapid test sequence. The `previous_output` included two renderings each of earlier sshd messages due to simultaneous journald and `/var/log/auth.log` ingestion. This is a false *correlation-count inflation* issue; the SSH events themselves were real.

**Correction:** the Ubuntu agent's journald collector filtered `SYSLOG_IDENTIFIER=sshd` while the auth.log collector remained in place:

```xml
<filter field="SYSLOG_IDENTIFIER" ignore_if_missing="yes">^(?!sshd$).*</filter>
```

**December 1 retest:** five separate SSH connections, identified by unique sshd PIDs and source ports, produced the frequency-five alert on the **fifth** connection. This is a **bounded regression result**, not proof that all duplicate collection paths have been eliminated.

## Verification and maintenance checklist

1. Back up the original Wazuh configuration before changes and retain the rollback copy outside GitHub.
2. Validate rules using appropriate Wazuh test utilities, then confirm events appear in actual endpoint telemetry and the Dashboard.
3. Record the **actual rule ID**, level, timestamp, agent and source in each test. Do not claim that a custom rule fired when a built-in rule was selected.
4. Inspect rule `previous_output`, `full_log` and native endpoint evidence for duplicate records, false positives and missing context.
5. Include at least one benign-control test where feasible; the Microsoft Edge Run-key update provided a useful naturally occurring example.
6. Verify that collection filters do not unintentionally remove useful non-target events.

### XML provenance and publication status

The original SOC VM rule file was exported and its SHA-256 recorded. A sanitized portfolio copy is committed as [local_rules.xml](local_rules.xml); the original complete export remains separate. The uploaded text was read back and verified against the sanitized content. The sanitized copy has not been independently runtime-tested on the manager; validate it with Wazuh test utilities and check for rule ID conflicts before deployment. Final repository-wide privacy and accuracy review remains open. The deployed rule file on the SOC VM remains the source of truth.
