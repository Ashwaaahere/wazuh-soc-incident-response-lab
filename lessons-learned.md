# Lessons Learned — Wazuh SOC Incident Response Lab

## 1. Count distinct activity, not merely matching messages

During IR-LAB-003, five Wazuh matches initially represented only three unique SSH connections. The correlation window was configured correctly for *messages*, but journald and auth.log were both reporting the same sshd activity.

**Improvement:** Filtered sshd out of the journald collector, retained auth.log, validated the collector and reran an authorized five-connection test. The custom detection then fired on five distinct connections in that bounded test.

**Transferable skill:** Detection quality depends on source normalization and ingestion behavior as much as rule logic.

## 2. An alert does not prove successful compromise

- SSH invalid usernames did not demonstrate successful login.
- File creation in /etc/cron.d did not schedule an executable Cron job; the entry was commented out.
- A systemd unit file change did not show service activation.
- An HKCU Run-key write did not demonstrate automatic startup execution.
- A high-severity encoded PowerShell alert matched an explicitly benign marker.

**Transferable skill:** Verify intent, process ancestry, execution state, consequences and collection scope before classifying an incident.

## 3. Native endpoint evidence matters

The Dashboard supplied fast searching and alert context, but endpoint journals, sudo actions, filesystem metadata, systemctl state and Windows Sysmon process and Registry events provided the detailed evidence needed to investigate.

**Transferable skill:** Triangulate SIEM detections with host artifacts and timelines instead of relying on alerts alone.

## 4. Rule-selection paths require observation

The encoded PowerShell simulation generated built-in rule 92057 rather than the previously tested custom 100103. The event was not lost. The exact internal selection sequence was not traced, so we report what fired instead of inventing a definitive explanation.

**Transferable skill:** Debug observed detection behavior before modifying a working ruleset.

## 5. Legitimate software can trigger persistence detections

A separate Microsoft Edge startup-related Run-key modification matched custom rule 100104. Signing information and process ancestry supported a **likely benign** assessment, with stated limits.

**Transferable skill:** Good detections need contextual triage and false-positive management rather than automatic malicious labeling.

## 6. Preserve evidence while describing acquisition limits

Working copies and hashes were collected, but the SOC archive was still growing during part of the acquisition. A copy-length byte comparison supported append-only growth at the time checked. The SSH journal text extract was not a native binary journal image.

**Transferable skill:** State exactly what was collected, what integrity checks establish and what they cannot establish.

## 7. Portfolio claims must be defensible

This lab demonstrates a functional SOC monitoring setup, rule testing, forensic-style analysis and a bounded detection improvement. It does **not** demonstrate deployment to production, a successful malicious compromise, automated containment or a comprehensive forensic image.

## Suggested next technical iterations

- Maintain the [published sanitized custom rule XML](detection-rules/local_rules.xml) and validate future changes against the deployed rules.
- Add automated safe test fixtures and negative controls for every rule.
- Measure detection precision across a larger event corpus without double-counted log sources.
- Document rollback verification and test non-SSH journald coverage after the filter.
- Extend Windows persistence detections to separate *configuration*, *activation* and *execution* behavior.

These are **future improvements**, not completed activities.
