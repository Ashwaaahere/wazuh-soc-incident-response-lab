# Evidence Index and Screenshot Collection Plan

**Status:** All 15 planned screenshots for IR-LAB-003 (including post-tuning verification), IR-LAB-004 and IR-LAB-005 have been uploaded as redacted derivatives. This directory intentionally contains no raw forensic logs or unredacted event exports.

## Published case studies

- [IR-LAB-003 — SSH attempts and correlation tuning](../investigations/IR-LAB-003-ssh-bruteforce.md)
- [IR-LAB-004 — Linux Cron and systemd file-integrity alerts](../investigations/IR-LAB-004-linux-persistence.md)
- [IR-LAB-005 — Windows PowerShell and Run-key activity](../investigations/IR-LAB-005-windows-persistence.md)
- [Evidence handling and integrity methodology](../forensics/evidence-methodology.md)

## Screenshot plan

| Proposed image | Case | What must be visible | Status |
| --- | --- | --- | --- |
| [IR-LAB-003 alert source](screenshots/IR-LAB-003/IR-LAB-003-alert-source-redacted.png) and [correlation details](screenshots/IR-LAB-003/IR-LAB-003-alert-correlation-redacted.png) | IR-LAB-003 | Original rule 100101, agent, timestamp, source IP, severity, and duplicated SSH previous_output | Uploaded; redacted derivatives |
| [Post-tuning event](screenshots/IR-LAB-003/IR-LAB-003-post-tuning-event-redacted.png) and [post-tuning correlation](screenshots/IR-LAB-003/IR-LAB-003-post-tuning-correlation-redacted.png) | IR-LAB-003 | Post-tuning 100101 alert from /var/log/auth.log: unique sshd PIDs and source ports; full five-event sequence also documented from preserved logs | Uploaded; redacted derivatives |
| [Cron alert](screenshots/IR-LAB-004/IR-LAB-004-cron-alert-redacted.png) and [Cron FIM details](screenshots/IR-LAB-004/IR-LAB-004-cron-fim-redacted.png) | IR-LAB-004 | Rule 100105, real-time FIM `added` event and `/etc/cron.d/ir-lab-004` | Uploaded; redacted derivatives |
| [systemd alert](screenshots/IR-LAB-004/IR-LAB-004-systemd-alert-redacted.png) and [systemd FIM details](screenshots/IR-LAB-004/IR-LAB-004-systemd-fim-redacted.png) | IR-LAB-004 | Rule 100106, real-time FIM `added` event and `/etc/systemd/system/ir-lab-004.service` | Uploaded; redacted derivatives |
| [Encoded command](screenshots/IR-LAB-005/IR-LAB-005-powershell-process-redacted.png), [process ancestry](screenshots/IR-LAB-005/IR-LAB-005-powershell-ancestry-redacted.png), [Sysmon Event 1](screenshots/IR-LAB-005/IR-LAB-005-powershell-sysmon-redacted.png), [rule 92057](screenshots/IR-LAB-005/IR-LAB-005-powershell-rule-redacted.png) | IR-LAB-005 | PowerShell encoded-command process creation, parent-child linkage, built-in rule 92057, T1059.001 | Uploaded; redacted derivatives |
| [Registry event](screenshots/IR-LAB-005/IR-LAB-005-registry-event-redacted.png), [Sysmon event details](screenshots/IR-LAB-005/IR-LAB-005-registry-sysmon-redacted.png), [Wazuh rule 100104](screenshots/IR-LAB-005/IR-LAB-005-registry-rule-redacted.png) | IR-LAB-005 | Rule 100104, Sysmon Event 13 Registry SetValue, benign `IR-LAB-005` Run-key value and T1547.001 | Uploaded; redacted derivatives |

**Screenshots must be from the actual lab.** Do not mock dashboard views or recreate an event image and present it as an original alert.

## Redaction checklist (before any GitHub commit)

- [ ] Remove visible credentials, access tokens, recovery codes, cookies and environment secrets.
- [ ] Hide Windows account names, security identifiers (SIDs), host-unique GUIDs and personally identifying paths unless essential and reviewed.
- [ ] Crop browser tabs, bookmarks, profile avatars, local network details not required for explanation and unrelated event data.
- [ ] Avoid uploading complete `alerts.json`, `auth.log`, Sysmon XML exports, shell histories, or full `ossec.conf`.
- [ ] Keep enough context to verify the rule ID, observable event, time and disposition.
- [ ] Clearly label any redaction and never alter a timestamp or alert value to improve the narrative.
- [ ] Confirm that the repository is still private before uploading; review again before making it public.

## Evidence handling convention

- Maintain original acquisitions and manifests **outside GitHub** in the controlled lab.
- For any redacted screenshots or textual excerpts, preserve a separate original and note that the published artifact is a derivative.
- Use UTC in incident timelines, recording any local-time conversion when needed.
- Mark observations, analyst inferences and gaps separately.
- Do not claim event execution, successful authentication or compromise from alert severity alone.

## Optional future layout

When vetted, screenshots can be stored here under subdirectories such as `screenshots/IR-LAB-003/`. No placeholder image files are needed.
