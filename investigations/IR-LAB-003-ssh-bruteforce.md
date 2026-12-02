# IR-LAB-003 — Repeated Invalid-User SSH Activity

**Case status:** Closed · Authorized lab simulation  
**Exercise date:** 2026-11-29 · **Further forensic analysis:** 2026-11-30 to 2026-12-01  
**Source:** Kali VM, `10.10.10.40`  
**Target:** Ubuntu Server `UBUNTU-ENDPOINT-01`, `10.10.10.30`, Wazuh agent `002`  
**Relevant detection:** Custom Wazuh rule `100101` (Level 8); built-in `5710` and `5712` (Level 10 for the observed 5712); MITRE ATT&CK **T1110**  
**Disposition:** No successful authentication from the simulated source observed during the reviewed interval.

## Objective

Test end-to-end visibility of repeated invalid SSH usernames, correlate activity to a specific remote source, determine whether authentication succeeded, and review how log-source duplication affects a frequency-based detection.

## Controlled activity and collection

The test source initiated SSH connections to TCP/22 on the Ubuntu lab endpoint using the nonexistent username `invaliduser`. Two initial interactive attempts included actual rejected password authentication, followed by noninteractive SSH connections using `BatchMode=yes`, `PubkeyAuthentication=no`, and `PreferredAuthentications=password`. No real accounts were targeted or password cracking performed.

The Ubuntu host's SSH journal and `/var/log/auth.log` were reviewed alongside manager-side Wazuh JSON alerts. Established TCP/22 sessions were checked at the end of the exercise.

## Timeline — 2026-11-29, UTC

| Time | Evidence-based event |
| --- | --- |
| 18:56:22 | An earlier Kali connection closed; no successful authentication evidenced. |
| 18:57:41 | PID 2008, source port 33856: invalid user; later PAM failure, failed password and preauthentication closure. |
| 18:59:45 | PID 2012, source port 50410: a separate interactive attempt; failed password and preauthentication closure. |
| 19:10:27 | PID 2085, source port 50518: noninteractive invalid-user connection. |
| 19:18:31.633 | PID 2106, source port 52770: first of five rapid noninteractive connections. |
| 19:18:33.828 | PID 2108, source port 52774: second. |
| 19:18:36.051 | PID 2110, source port 52782: third. |
| **19:18:36.582** | **Wazuh custom rule 100101 (Level 8) fired.** |
| 19:18:38.388 | PID 2112, source port 52798: fourth. |
| 19:18:40.597 | PID 2114, source port 52806: fifth. |
| 19:18:40.604 | Wazuh built-in rule 5712 (Level 10) fired. |

The preserved journal showed **nine distinct SSH connections** across the examined interval, differentiated by sshd PID and client source port. The final five occurred within about nine seconds. These noninteractive connections should not be described as five confirmed password guesses.

## Key investigative finding: duplicate event ingestion

The original custom alert had `frequency=5`, but its prior events included two log records each for PID 2106 and PID 2108, with different journald/syslog representations. Its final record referred to PID 2110.

**Five matching log records represented only three distinct SSH connections when custom rule 100101 fired.**

The Ubuntu Wazuh agent was collecting both journald and `/var/log/auth.log`. That overlap inflated the correlation count. A rule firing as configured did not mean its five matches represented five different network connections.

## Authentication and live-session assessment

- The reviewed SSH journal included `Invalid user`, `Failed password`, PAM failures and `[preauth]` closures.
- No `Accepted password` or `Accepted publickey` line from the simulated source appeared in the reviewed **18:50–19:25 UTC** window.
- A later `ss` check found no established SSH session from `10.10.10.40`; an administrative connection from a different peer was present.
- These findings are bounded by the query window and point-in-time checks; they are **not** proof of zero activity outside the collected evidence.

## Root cause, corrective action and regression test

On the Ubuntu agent, the original `/var/ossec/etc/ossec.conf` was backed up to `ossec.conf.pre-ssh-dedup`. The journald localfile collector was modified to exclude records with `SYSLOG_IDENTIFIER=sshd`, while continuing to collect `/var/log/auth.log`:

```xml
<filter field="SYSLOG_IDENTIFIER" ignore_if_missing="yes">^(?!sshd$).*</filter>
```

The logcollector configuration test passed and the agent restarted successfully. On **2026-12-01 UTC**, an initial single SSH attempt produced one matching rule 5710 alert in the scoped check. A subsequent controlled five-connection retest produced five distinct sshd PIDs/ports (3872, 3874, 3876, 3878 and 3880) between **00:46:54.543 and 00:47:03.301 UTC**. Custom rule **100101 fired at 00:47:03.396 UTC**, with four distinct preceding PIDs/ports in `previous_output` and the fifth in `full_log`.

This validates the corrected threshold **for the tested pattern**; it does not establish comprehensive absence of duplicates or preservation of every non-SSH journald event.

## Response, limitations and conclusion

The simulation was authorized and stopped without need for containment. There was no evidence of successful authentication, host compromise, or impact to confidentiality/integrity/availability in the reviewed sources.

**Investigation lesson:** Count distinct events using source ports and sshd PIDs, not alert frequency alone. Preserve independent endpoint logs and verify telemetry pipelines before interpreting correlation thresholds.

### Evidence handling

Working copies of the November 29 Wazuh alert archive, Ubuntu auth log and an extracted SSH journal were preserved with SHA-256 fingerprints and manifests. The journal text export is not a binary journal acquisition. Raw records and private identifiers are intentionally not included here. See the [evidence methodology](../forensics/evidence-methodology.md) for provenance notes.

**Scope:** One isolated, authorized lab exercise; not a real intruder or successful brute-force compromise.
