# Resume Bullets — Advanced Wazuh SOC & Incident Response Lab

Use these bullets under a **Projects** entry. They refer to verified *lab* exercises, not employment or production security operations. Select 2–3 depending on the job description.

**Project name:** Advanced Wazuh SOC, Detection Engineering & Incident Response Lab  
**Technology:** Wazuh 4.14.10, Ubuntu Server, Windows 11, Sysmon, auditd, VirtualBox, Linux SSH logs, Python/PowerShell where applicable

## Recommended version — Security Engineer / SOC / Incident Response

- Built an isolated **Wazuh SOC lab** with Ubuntu and Windows monitoring endpoints, integrating **Sysmon, auditd, SSH authentication logs, and real-time file integrity monitoring** for security-event investigation.
- Developed and tested **6 custom Wazuh detection rules** for SSH invalid-user correlation, privileged command visibility, encoded PowerShell, Windows Run-key changes, Cron file changes, and systemd service-file modifications.
- Investigated **3 controlled incident scenarios**, correlating Wazuh alerts with Sysmon process/Registry events, SSH journals, sudo records, and systemd/Cron state to distinguish detected behaviors from actual execution or compromise.
- Diagnosed SSH alert-count inflation caused by duplicate **journald and auth.log** ingestion; tuned event collection and validated that a frequency-five rule fired after **5 distinct SSH connections** instead of **3** in a controlled regression test.

## Compact version — if the resume has space for two bullets

- Built a multi-endpoint Wazuh SOC lab with Linux/Windows telemetry, created **6 custom detections**, and investigated **3 authorized security scenarios** spanning SSH authentication, Linux persistence locations, and Windows PowerShell/Registry events.
- Corrected duplicate SSH log ingestion that inflated a frequency-five detection at **3 distinct connections**; validated the tuned pipeline against **5 unique SSH connections** using PID/port correlation and preserved investigation evidence.

## If tailoring to Incident Response / Digital Forensics

- Reconstructed SSH and Windows process timelines from **Wazuh, Linux authentication/journal, and Sysmon** events; identified event deduplication issues and differentiated benign file/Registry changes from executed persistence.
- Preserved hashed working copies of selected Wazuh and Ubuntu logs with **SHA-256 manifests**, documenting live-log growth, evidence scope and acquisition limitations across **3 lab investigations**.

## Interview boundaries

**Do not claim:** production SOC deployment, successful real-world attacker containment, malware compromise, automated remediation, formal chain of custody, or forensic disk imaging.

**Be prepared to explain:** custom `100103` vs built-in `92057` alert selection, why 5 records originally represented 3 SSH connections, why an FIM event does not prove persistence execution, and why a valid signature is not proof that all related activity is harmless.

**Project:** [wazuh-soc-incident-response-lab](../README.md)
