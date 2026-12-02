# Advanced Wazuh SOC & Incident Response Lab

Hands-on, isolated cybersecurity lab focused on **detection engineering, incident response, digital forensics, threat hunting, and detection-quality improvement**.

> **Status:** Core lab implementation (Weeks 1–5) and the initial Week 6 portfolio package are documented. The sanitized custom detection XML is now included; final publication/privacy review remains open. All simulations were authorized and performed in a controlled environment.

## Highlights

- Deployed Wazuh Manager, Indexer, Dashboard and Filebeat on an Ubuntu Server VirtualBox VM.
- Monitored Ubuntu with Wazuh, Linux auth logs, auditd and file-integrity monitoring; monitored Windows 11 with Wazuh and Sysmon.
- Developed and tested six custom rules: SSH invalid-user correlation (100101), privileged password-status command visibility (100102), encoded PowerShell (100103), Registry Run-key modification (100104), Cron file changes (100105) and systemd service-file changes (100106).
- Investigated three authorized scenarios using endpoint and Wazuh evidence: **IR-LAB-003** (repeated failed SSH activity), **IR-LAB-004** (Cron/systemd test artifacts), and **IR-LAB-005** (benign encoded PowerShell and Windows Run-key value).
- Preserved working copies of November 29 and December 1 alerts and Ubuntu SSH evidence; recorded SHA-256 fingerprints and limitations of live-log collection.
- Found that overlapping journald and `/var/log/auth.log` ingestion inflated SSH correlation counts: five log records represented only three distinct connections. After filtering `sshd` from the journald collector, a controlled five-connection test generated a custom rule 100101 alert on five distinct SSH PIDs/ports.
- Investigated a separate Microsoft Edge Run-key change as **likely benign** after reviewing signature, command line and Sysmon process ancestry.

## Architecture

See [SOC lab architecture](architecture/soc-architecture.md) for the logical network, virtual machines, telemetry flow and management interfaces. For setup and validation, see [SOC server setup](setup/wazuh-installation.md) and [endpoint configuration](setup/endpoint-configuration.md).

## Detection summary

| Rule | Detection | Notes |
| --- | --- | --- |
| 100101 | Repeated SSH invalid usernames from one source | ATT&CK T1110; duplicate collection identified and tested |
| 100102 | Privileged password-status command | Administrative telemetry, not proof of privilege escalation |
| 100103 | Encoded PowerShell command | ATT&CK T1059.001; built-in rule **92057** fired for the Week 4 PowerShell-parent scenario |
| 100104 | Registry Run-key `SetValue` | ATT&CK T1547.001; can also detect legitimate application startup changes |
| 100105 | Changes under `/etc/cron.d` | ATT&CK T1053.003 |
| 100106 | Changes under `/etc/systemd/system` | ATT&CK T1543.002 |

See the [detection engineering inventory](detection-rules/detection-explanations.md) for observed rule behavior and limitations, and [custom rule XML](detection-rules/local_rules.xml) for the six rule definitions exported from the SOC VM. The portfolio copy omits the lab-only Windows test rule 100777 and example comments; the original backup is retained separately. Validate the rules against your Wazuh version and existing configuration before deployment.

## Investigation summaries

| Case | Activity | Evidence-based disposition |
| --- | --- | --- |
| IR-LAB-003 | Kali to Ubuntu invalid-user SSH connections | Authorized simulation; no successful Kali authentication observed in the reviewed interval |
| IR-LAB-004 | Benign Cron and systemd persistence-location artifacts | Authorized simulation; no execution observed for the test artifacts |
| IR-LAB-005 | Benign encoded PowerShell and Run-key modification | Authorized simulation; no registry-triggered Notepad launch established |

See the [evidence index](evidence/README.md) for **15 redacted screenshots** supporting the incident reports and the SSH regression test, and [forensics methodology](forensics/evidence-methodology.md) for recorded SHA-256 values and collection limitations.

## Evidence and limitations

This repository contains **redacted** screenshot derivatives, bounded investigative descriptions and selected configuration excerpts. It will **not** publish raw complete auth logs, forensic archives, secrets, unique host/user identifiers or sensitive endpoint data.

The source logs were sometimes actively growing at collection time. For those, the copied files were individually hashed and byte-compared against the source's matching prefix; these are defensible **working-copy integrity checks**, not a full-disk image or a formal chain-of-custody procedure. An alert rule or ATT&CK mapping does not by itself establish malicious intent or endpoint compromise.

## Portfolio roadmap

- [x] Private repository initialized
- [x] Project overview and logical architecture
- [x] Publish three evidence-grounded incident case studies
- [x] Document six detection behaviors and SSH correlation regression findings
- [x] Add 15 redacted evidence screenshots and evidence-handling methodology
- [x] Add reproducibility/setup notes and lessons learned
- [x] Add interview preparation guide
- [x] Export and sanitize original `local_rules.xml` for reproducible rule implementation
- [ ] Perform final privacy/redaction and accuracy review before considering public visibility

## Professional presentation

- [Lessons learned](lessons-learned.md)
- [Interview preparation](portfolio/interview-preparation.md)
- [Evidence index](evidence/README.md)

## Technology

Wazuh 4.14.x · Ubuntu Server · Windows 11 · Sysmon · auditd · VirtualBox · Kali Linux · GitHub Markdown

All test activities were confined to authorized lab systems.
