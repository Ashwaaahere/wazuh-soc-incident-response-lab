# IR-LAB-004 — Linux Cron and systemd Persistence-Location Investigation

**Case status:** Closed · Authorized lab simulation  
**Exercise date:** 2026-11-29  
**Endpoint:** Ubuntu Server `UBUNTU-ENDPOINT-01`, Wazuh agent `002`  
**Detections:** Custom rules `100105` and `100106` (Level 8); ATT&CK **T1053.003** and **T1543.002**  
**Disposition:** Both file additions detected; **no execution of either test artifact observed**.

## Objective

Determine whether Wazuh real-time file-integrity monitoring (FIM) can identify changes to two Linux persistence-capable directories, and distinguish **artifact creation** from **scheduled execution** or **service activation**.

## Baseline and benign simulation

The Ubuntu agent and auditd were running and the relevant FIM paths were monitored. No previous test artifacts were found in the scoped pre-check.

### Test A — Cron

Created the root-owned file `/etc/cron.d/ir-lab-004` using `sudo tee` with only commented lines:

```cron
# IR-LAB-004: simulated persistence artifact
# */5 * * * * root /usr/bin/logger IR-LAB-004
```

Because both lines are comments, this file contained **no active scheduled job**.

Wazuh reported custom rule **100105**, Level 8, on an `added` real-time FIM event at **19:43:02 UTC**. The expanded alert identified the test path and ATT&CK T1053.003. The observed file was root-owned, mode `0644`, size **91 bytes**, with creation metadata aligning to the alert. The sudo journal independently attributed the creation to the authorized operator account executing `/usr/bin/tee` as root.

### Test B — systemd

Created `/etc/systemd/system/ir-lab-004.service` using `sudo tee`:

```ini
[Unit]
Description=IR-LAB-004 simulated systemd persistence
[Service]
Type=oneshot
ExecStart=/usr/bin/true
```

Wazuh reported custom rule **100106**, Level 8, at approximately **20:00:09 UTC**. File metadata and the sudo journal showed a root-owned file created at that time by the authorized operator. The expanded Dashboard alert is now preserved in screenshots and confirms `syscheck.event=added`, `syscheck.mode=realtime`, and `syscheck.path=/etc/systemd/system/ir-lab-004.service`, alongside rule 100106 and ATT&CK T1543.002.

The unit was **not enabled or started** as part of the exercise.

## Timeline — 2026-11-29, UTC

| Time | Observed event |
| --- | --- |
| **19:43:02** | Cron test file created via authorized `sudo tee`; Wazuh 100105 detected addition. |
| 19:45:04 | Normal `debian-sa1` system-accounting Cron activity; unrelated to the test artifact. |
| 19:55:01 | Additional root Cron session; inspected excerpt did not identify it as the test artifact. |
| **20:00:09** | systemd test unit created via authorized `sudo tee`; Wazuh 100106 fired. |
| After creation | Service state reviewed: `static` and `inactive`, with no service-journal entries in queried range. |
| Week 5 | Both test paths were subsequently checked and found absent. |

## Verification of execution and persistence state

**Cron:** Searches for the test marker found no execution records, and the file contained no executable schedule. Nearby unrelated system Cron activity was not misattributed.

**systemd:** The inspected unit had `LoadState=loaded`, `ActiveState=inactive`, `UnitFileState=static`, `NRestarts=0`, and empty start/exit timestamps. The scoped `journalctl -u` check returned no entries. Note that **static** does not mean impossible to start; it means the unit has no direct install directives.

**Cleanup:** Removal was initially reported without terminal verification output. A later Week 5 hunt explicitly checked both paths and found them absent, providing stronger follow-up evidence.

## Detection logic and limits

- Rule 100105 detects monitored Cron directory file additions/changes, not successful scheduled execution.
- Rule 100106 detects monitored systemd service-file additions/changes, not activation or persistence success.
- A root-owned file does not identify its human creator; sudo logs provide a more specific actor trail.
- The exercises did not cover every persistence surface such as user crontabs, every systemd unit directory, or unmonitored startup mechanisms.
- The configured custom additions/changes rules do not by themselves establish deletion coverage.

## Disposition

**Closed: authorized, benign persistence-location simulation.** The investigation demonstrated FIM alerting, endpoint-side artifact validation, sudo actor correlation and execution-status checking. No confirmed malicious persistence, unauthorized activity or compromise appeared in the reviewed evidence.

**Core lesson:** A persistence-location file change is an investigation trigger; verifying content, origin and actual execution is a separate analytical step.
