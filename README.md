# Wazuh SOC & Incident Response Lab

A hands-on security operations lab built to develop practical skills in **SIEM monitoring, detection engineering, incident response, threat hunting and digital forensics** across Windows and Linux systems.

## Project overview

The lab uses a centralized Wazuh deployment to collect endpoint telemetry, detect suspicious activity, investigate alerts and validate detection logic through controlled security simulations.

| 2 monitored endpoints | 6 custom detection rules | 3 incident investigations | 15 evidence screenshots |
| :---: | :---: | :---: | :---: |

## Architecture

```mermaid
flowchart LR
    K[Kali Linux - test system] --> U[Ubuntu endpoint]
    U -->|SSH logs, auditd, FIM| M[Wazuh Manager]
    W[Windows 11 endpoint] -->|Sysmon, Windows events| M
    M --> F[Filebeat]
    F --> I[Wazuh Indexer]
    I --> D[Wazuh Dashboard]
```

The central Wazuh stack runs on an Ubuntu Server virtual machine. Endpoint agents collect security telemetry for centralized analysis and investigation.

[Architecture details](architecture/soc-architecture.md) · [Server setup](setup/wazuh-installation.md) · [Endpoint configuration](setup/endpoint-configuration.md)

## Detection engineering

| Rule ID | Detection | MITRE ATT&CK |
| --- | --- | --- |
| 100101 | Repeated invalid SSH usernames from a single source | T1110 |
| 100102 | Privileged password-status inspection | — |
| 100103 | Encoded PowerShell command | T1059.001 |
| 100104 | Windows Registry Run-key value modification | T1547.001 |
| 100105 | Linux Cron file changes | T1053.003 |
| 100106 | Linux systemd service-file changes | T1543.002 |

[Custom rule XML](detection-rules/local_rules.xml) · [Detection logic and validation](detection-rules/detection-explanations.md)

## Incident investigations

| Case | Investigation | Finding |
| --- | --- | --- |
| [IR-LAB-003](investigations/IR-LAB-003-ssh-bruteforce.md) | SSH authentication failures | Correlated repeated invalid-user connections; no successful Kali authentication observed in the reviewed interval. |
| [IR-LAB-004](investigations/IR-LAB-004-linux-persistence.md) | Linux Cron and systemd changes | Detected controlled file changes; no execution of the test artifacts was observed. |
| [IR-LAB-005](investigations/IR-LAB-005-windows-persistence.md) | Encoded PowerShell and Registry Run-key activity | Correlated process and Registry events; registry-triggered execution was not established. |

## Key technical achievement

Identified duplicate SSH event ingestion from journald and `/var/log/auth.log` that caused a frequency-five rule to trigger after only **three distinct connections**. Filtered duplicate sshd telemetry and validated the corrected correlation threshold against **five distinct SSH connections** using PID and source-port correlation.

## Digital forensics

Collected and correlated selected endpoint and Wazuh alerts, reconstructed event timelines, and preserved working-copy integrity using SHA-256 hashes and source-prefix comparisons. Investigation evidence includes 15 redacted screenshot derivatives.

[Evidence screenshots](evidence/README.md) · [Forensic methodology](forensics/evidence-methodology.md) · [Lessons learned](lessons-learned.md)

## Technology stack

Wazuh 4.14.x · Ubuntu Server · Windows 11 · Sysmon · auditd · Filebeat · Kali Linux · VirtualBox · MITRE ATT&CK

## Scope and limitations

All exercises were authorized and conducted in an isolated lab. Alerts and ATT&CK mappings indicate observed behavior, not necessarily malicious intent or compromise. Working-copy integrity checks are not full-disk acquisition or formal chain of custody. Custom rule behavior and built-in rule selection are documented in the detection inventory. Review compatibility before deploying rules in another environment.

## License

The custom detection rule XML is licensed under [GPL-2.0-only](detection-rules/LICENSE). Original documentation, reports and screenshots are excluded from that grant; applicable third-party rights are preserved. See [licensing details](LICENSE.md).
