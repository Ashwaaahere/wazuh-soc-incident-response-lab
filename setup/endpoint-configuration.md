# Endpoint Collection and Detection Validation

## Scope and safety

This guide records **observed capabilities** from the authorized Wazuh lab and explains a safe verification approach. It does not reproduce unredacted agent configuration files or unverified operating-system installation commands. Use current [Wazuh agent documentation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/index.html) when deploying to a fresh environment.

The monitored endpoints were on an isolated subnet with a Wazuh Manager at `10.10.10.10`.

## Monitored systems

| Endpoint | Wazuh agent | Private lab IP | Telemetry |
| --- | --- | --- | --- |
| `UBUNTU-ENDPOINT-01` | 002 | `10.10.10.30` | Linux SSH authentication logs, journald, auditd and real-time FIM |
| `SURFACE-WIN-01` | 003 | `10.10.10.20` | Windows event channels, Sysmon process creation and Registry value modifications |

An earlier registered Windows endpoint (agent 001) was not used as a primary monitored system in the final documented cases.

## Ubuntu endpoint

### Collection sources verified during the lab

- `/var/log/auth.log` for SSH invalid-user events.
- `journald` for other configured journal-based events.
- Real-time Wazuh FIM at selected lab directories, including `/etc/cron.d` and `/etc/systemd/system`.
- auditd as a supporting Linux audit source.

Check the agent state and configuration on **the Ubuntu endpoint**, not on the SOC server:

```bash
sudo systemctl is-active wazuh-agent
sudo systemctl is-active auditd
sudo /var/ossec/bin/wazuh-logcollector -t
```

The last command was used in the recorded tuning verification; success means the collector configuration test completed, not that every data source's semantic coverage was exhaustively tested.

### SSH duplicate-source correction

The original setup collected the same `sshd` invalid-user message from both `journald` and `/var/log/auth.log`. In IR-LAB-003, custom rule `100101` fired on five records that represented only **three distinct SSH connections**.

After backing up `/var/ossec/etc/ossec.conf`, the operator added this filter **within the journald localfile block** while retaining the auth.log collector:

```xml
<filter field="SYSLOG_IDENTIFIER" ignore_if_missing="yes">^(?!sshd$).*</filter>
```

Then the configuration was tested and the agent restarted. The restricted regression showed a single SSH invalid-user event collected from auth.log, followed by a separate five-connection test that caused rule `100101` to fire on the fifth unique sshd PID/source-port combination.

**Do not apply this filter indiscriminately:** it is specific to this lab's selected log sources. Validate what it excludes and verify other journald telemetry after changes.

### Cron and systemd FIM validation

The original IR-LAB-004 created harmless test files in:

- `/etc/cron.d/ir-lab-004` — a **commented-out** Cron line; no active schedule.
- `/etc/systemd/system/ir-lab-004.service` — a benign service declaration that was **not enabled or started**.

Wazuh rules `100105` and `100106` detected file **addition** events. The investigation checked file contents, root ownership, timestamps, `sudo` attribution, Cron/systemd logs and service activation state. Both paths were later confirmed absent in a scoped hunt.

A FIM add event proves a file appeared in the monitored directory—not that a task executed.

## Windows Surface endpoint

### Telemetry

- Wazuh Windows service (`WazuhSvc`)
- Sysmon64 service and `Microsoft-Windows-Sysmon/Operational` channel
- Sysmon **Event ID 1**: process creation
- Sysmon **Event ID 13**: Registry `SetValue`

The documented test created a benign UTF-16LE Base64 PowerShell command that printed a marker. The relevant alert was built-in rule **92057** (Level 12), with PowerShell parent PID **3244** and child PID **14016**. The custom rule `100103` had fired in an earlier cmd-parent test, but **was not** the alert selected in this exercise.

A separate action from the **parent** PowerShell created a benign HKCU Run-key value pointing to Notepad; custom rule **100104** (Level 8) detected it. A previous unrelated Notepad launch was not attributed to execution of that Registry value. The test value was removed and a subsequent query reported it absent.

### Non-destructive Windows health checks

Run in **Windows PowerShell on the Surface endpoint**:

```powershell
Get-Service WazuhSvc, Sysmon64
Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational
```

To search for relevant Sysmon event types in a controlled time range:

```powershell
Get-WinEvent -FilterHashtable @{
  LogName = 'Microsoft-Windows-Sysmon/Operational'
  Id = 1, 13
  StartTime = (Get-Date).AddHours(-24)
} -ErrorAction SilentlyContinue | Select-Object -First 20 TimeCreated, Id, ProviderName
```

This example only queries events; it does not execute encoded scripts or modify Registry values.

## Detection and evidence guidance

| Rule ID | Observed purpose | Main limitation |
| --- | --- | --- |
| 100101 | SSH invalid-user correlation | Counts matching records; deduplicate log sources |
| 100102 | Password-status command visibility | Not independent proof of privilege escalation |
| 100103 | Encoded PowerShell custom detection | Built-in 92057 appeared for PowerShell-parent scenario |
| 100104 | Registry Run-key SetValue | Legitimate apps (such as Edge) may generate alerts |
| 100105 | Cron directory file change | Does not show Cron execution |
| 100106 | systemd service-file change | Does not show unit activation |

The evidence screenshots and case analyses are in [Evidence index](../evidence/README.md) and [Investigations](../investigations/). Only sanitized artifacts are suitable for GitHub.

## What is **not** claimed

No successful unauthorized login, active malicious persistence, automated containment, malware infection or real-world compromise was demonstrated in these cases.
