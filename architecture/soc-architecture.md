# SOC Lab Architecture

## Overview

The lab uses an isolated Ethernet network (10.10.10.0/24) to connect the SOC server, monitored endpoints and a controlled Kali attack-simulation machine. The SOC server runs as an Ubuntu Server VM on a Windows host under VirtualBox.

```mermaid
flowchart TB
    HOST["Windows physical host • VirtualBox"]
    SOC["Ubuntu SOC VM<br/>Wazuh Manager • Indexer • Dashboard • Filebeat<br/>Lab: 10.10.10.10"]
    HOST --- SOC
    MGMT["Host-only management<br/>192.168.56.10"]
    NAT["VirtualBox NAT interface<br/>10.0.2.15"]
    SW["Netgear unmanaged switch<br/>Isolated 10.10.10.0/24"]
    WIN["Surface Windows 11<br/>10.10.10.20<br/>Agent 003 • Sysmon"]
    UB["Ubuntu Server endpoint VM<br/>10.10.10.30<br/>Agent 002 • auditd • FIM • SSH"]
    KALI["Kali Linux VM<br/>10.10.10.40<br/>Authorized SSH test source"]
    SOC --- MGMT
    SOC --- NAT
    SOC --- SW
    WIN -->|"Windows security events"| SW
    UB -->|"Linux auth • auditd • FIM"| SW
    KALI --- SW
    KALI -. "Controlled SSH tests" .-> UB
```

## Network and agent inventory

| Component | Address / ID | Role |
| --- | --- | --- |
| SOC Ubuntu Server VM | 10.10.10.10 | Wazuh Manager, Indexer, Dashboard and Filebeat |
| SOC VM host-only interface | 192.168.56.10 | Management/dashboard access from its Windows host |
| SOC VM NAT interface | 10.0.2.15 | Separate NAT connectivity |
| Surface Windows 11 | 10.10.10.20 / agent 003 | Sysmon and Wazuh Windows endpoint |
| Ubuntu Server endpoint | 10.10.10.30 / agent 002 | SSH, auditd, FIM and Wazuh Linux agent |
| Kali Linux VM | 10.10.10.40 | Authorized simulation traffic |

The Wazuh manager also has a registered agent 001 (WIN-ENDPOINT-01), but it was not one of the two primary endpoints used in the documented Week 4/5 investigations. Agents may show as disconnected when their host devices are powered off; that does not invalidate historical evidence.

## Data flow

1. Endpoint operating-system and Sysmon/audit records are collected by agents.
2. Agents forward monitored events over the isolated lab network to the Wazuh Manager.
3. The Manager evaluates built-in and custom detection rules.
4. Filebeat transports alerts to the Wazuh Indexer, where the Dashboard supports search and investigation.
5. Incident investigations cross-reference dashboard alerts against native endpoint logs, process ancestry and configuration checks.

## Physical versus logical topology

The diagram represents **logical** network communication. It does not assert that all VirtualBox guests run on the same physical host. The lab is a controlled, isolated test environment rather than a production SOC.

## Operational notes

- The SOC VM has separate bridged/lab, host-only management and NAT interfaces.
- The Ubuntu agent's SSH activity was originally ingested via both journald and `/var/log/auth.log`; a tested journal filter excludes `SYSLOG_IDENTIFIER=sshd` while preserving the auth.log collector.
- Linux FIM monitors the lab's selected Cron and systemd service-file directories.
- Windows Sysmon Event IDs 1 and 13 supported process/Registry investigations.
- Real IPs in this example are private lab-only addresses, but public screenshots should still be reviewed for user names, identifying GUIDs and tokens.
