# IR-LAB-005 — Windows Encoded PowerShell and Run-Key Investigation

**Case status:** Closed · Authorized lab simulation  
**Exercise date:** 2026-11-29  
**Endpoint:** Windows 11 Surface `SURFACE-WIN-01`, Wazuh agent `003`, Sysmon  
**Detections:** Built-in `92057` (Level 12), custom `100104` (Level 8); MITRE ATT&CK **T1059.001** and **T1547.001**  
**Disposition:** Benign scripted activity detected; **no Registry-triggered Notepad execution established**.

## Objective

Validate detection and investigation of an encoded PowerShell child process and a Windows user Run-key change. Correlate events with Sysmon ProcessGuid/process ancestry without incorrectly attributing a Registry modification to a child process that did not perform it.

## Endpoint baseline

The Windows Wazuh service and Sysmon64 were running, and the Sysmon Operational event channel was enabled. Existing test Registry values were checked before the exercise.

## Authorized simulation

**Encoded command:** An interactive elevated PowerShell session constructed a UTF-16LE Base64 representation of:

```powershell
Write-Output "IR-LAB-005-POWERSHELL-TEST"
```

A child `powershell.exe -NoProfile -EncodedCommand ...` executed that benign marker. The output appeared on screen. Sysmon Event ID **1** captured the child process, its encoded command-line argument and parent relationship.

**Run-key change:** The operator then created a user-scoped Registry value:

```text
HKCU\Software\Microsoft\Windows\CurrentVersion\Run\IR-LAB-005
    C:\Windows\System32\notepad.exe
```

Sysmon Event ID **13** recorded the value modification. The registry value was a benign pointer to Notepad; it was not a test of Windows logon execution, and the operator did not reboot to trigger it.

## Investigative timeline — 2026-11-29, UTC

| Time | Source and finding |
| --- | --- |
| **20:16:46.130** | Sysmon Event ID 1: Windows Terminal launches interactive PowerShell, PID **3244**. |
| ~20:17 | A separate WindowsApps Notepad process with **Explorer.exe** parent is recorded, well before the test Run-key modification. |
| **20:24:41.581** | Sysmon Event ID 1: PowerShell PID 3244 spawns encoded-command child PID **14016**. |
| **20:24:42.670** | Wazuh built-in rule **92057**, Level 12, alerts on the PowerShell-parent encoded-child behavior. |
| **20:40:08.340** | Sysmon Event ID 13: **parent PowerShell PID 3244** writes the Run-key value. |
| **20:40:09.347** | Wazuh custom rule **100104**, Level 8, alerts on the Registry `SetValue`. |
| Later | Operator removes the test value; a subsequent query confirms that the value no longer exists. |

## Detection and process-correlation findings

**Encoded PowerShell:** An initial search for the **decoded marker** in Sysmon Event ID 1 found no match; Sysmon retained the encoded argument rather than the decoded string. Searching for `EncodedCommand` returned the process event.

The lab had a custom encoded PowerShell rule **100103** that had fired in an earlier `cmd.exe`-parent test. For this scenario, the alert actually recorded was **built-in 92057**, not 100103. The observed parent-child pattern is consistent with the more specific rule being selected, but the engine rule-selection path was **not independently traced**. Event collection was working despite the differing rule ID.

**Registry:** Sysmon Event ID 13 and Wazuh 100104 identified the parent interactive PowerShell (PID 3244) as the actor modifying the Registry value. The encoded child (PID 14016) **did not** perform the recorded Run-key change. Timestamp proximity and shared session do not establish that the child caused the Registry operation.

**Notepad:** A separately observed WindowsApps Notepad process preceded the Registry write and had Explorer.exe ancestry. It is not evidence that the newly created Run key executed Notepad. The reviewed search cannot establish that no other Notepad process ever ran.

## Cleanup and disposition

The test Run-key value was removed with a targeted `Remove-ItemProperty` operation. A follow-up query returned that the property no longer existed. No other Run-key values were intentionally changed.

**Closed: authorized activity without confirmed compromise.** The case validated Windows telemetry ingestion, detection of encoded process execution and Registry modifications, parent/child correlation, and caution in interpreting high-severity alerts.

## Additional finding from Week 5: likely benign application alert

The same Registry-detection rule also alerted at **20:17:35.656 UTC** on an unrelated Microsoft Edge auto-launch Run-key update. The associated `msedge.exe` process (PID **552**) had `explorer.exe` parentage, a Microsoft-valid executable signature during the subsequent check and startup-oriented command-line flags. The event was assessed as **likely benign**, not definitively cleared: a contemporary valid signature does not independently prove that the exact historical file bytes were unchanged.

**Core lesson:** Rule matches indicate behavior worth investigating; severity, ATT&CK mapping and even a shared process session are not sufficient to infer malicious intent, persistence execution or causality.

### Evidence privacy

Full raw Sysmon records can contain user identifiers, SIDs, ProcessGuids and command-line content. Public artifacts should be redacted and reduced to the fields necessary to explain the investigation.
