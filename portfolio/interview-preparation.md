# Interview Preparation — Wazuh SOC and Incident Response Lab

Use this page to explain **verified work**, not to memorize inflated impact claims. Keep the exact events and limitations available in the linked investigation reports.

## Project introduction — about 45 seconds

"I built an isolated Wazuh lab with an Ubuntu SOC server, an Ubuntu monitored endpoint, a Windows Sysmon endpoint, and a Kali test VM. I configured six custom detection rules and ran three authorized investigations covering SSH authentication, Linux Cron/systemd changes, and Windows PowerShell/Registry behavior. The most valuable part was troubleshooting a detection-quality problem: Wazuh correlated five log messages, but only three were distinct SSH connections because the agent ingested both journald and auth.log. I changed the collection filter and validated the threshold with a controlled five-connection retest. I also investigated native endpoint logs and preserved hashed working evidence copies, including the limits of those copies."

## Q1. What was the hardest technical problem?

**Answer:** A frequency-based SSH rule appeared to fire after fewer than five distinct connections. Reviewing `previous_output`, sshd PIDs and source ports showed duplicate event ingestion. After narrowing journald collection for sshd and retaining auth.log, the bounded retest triggered on five distinct connections.

**Evidence:** [SSH case study](../investigations/IR-LAB-003-ssh-bruteforce.md).

## Q2. Why didn't you call the SSH activity a successful brute-force attack?

**Answer:** The simulation used a nonexistent user. The observed results included invalid-user and preauthentication rejection events. No successful authentication was observed in the reviewed window; there was no demonstrated compromise. T1110 was a detection mapping, not a claim of attacker success.

## Q3. How did you differentiate Linux persistence from file creation?

**Answer:** Wazuh FIM detected additions under Cron and systemd paths. I examined file contents, metadata, sudo actor records, relevant journals and service state. The Cron line was commented out and the systemd unit was static/inactive with no observed execution. Detecting a persistence-capable location is not itself evidence of active persistence.

**Evidence:** [Linux case study](../investigations/IR-LAB-004-linux-persistence.md).

## Q4. What did you learn from the PowerShell and Registry case?

**Answer:** Sysmon Event 1 showed a parent PowerShell process launching an encoded child, while Event 13 showed the **parent** later editing a Run key. Wazuh emitted built-in rule 92057 for the encoded child and custom 100104 for the Registry change. The encoded child did not perform the recorded Registry modification.

**Evidence:** [Windows case study](../investigations/IR-LAB-005-windows-persistence.md).

## Q5. How did you handle false positives?

**Answer:** A Microsoft Edge auto-start Registry change hit the Run-key detection. Process ancestry, command-line context and a valid Microsoft signature on the checked executable supported a *likely benign* conclusion. I did not claim exhaustive proof of safety from one signature check.

## Q6. What does SHA-256 prove in your forensic workflow?

**Answer:** A recomputed matching digest supports that a preserved copy has not changed relative to the recorded digest. It doesn't prove who generated the original logs, nor a legal chain of custody. For a growing Wazuh archive I used a prefix byte comparison because the live file had appended additional data after the working copy was made.

## Q7. What would you improve next?

**Answer:** Maintain the [published sanitized rule XML](../detection-rules/local_rules.xml), expand benign/negative test fixtures, recheck non-SSH journald coverage after filtering, and add rule-level false-positive metrics across a larger event dataset. I would also improve evidence acquisition and rollback automation.

## Honest resume/interview boundaries

- Say "**built and investigated an isolated lab**," not "operated a production SOC."
- Say "**created six custom rules**," not "wrote six standalone malware detections."
- Say "**three controlled investigations**," not "responded to three real attacks."
- Say "**collected and hashed working log copies**," not "performed complete forensic imaging."
- Say "**verified one SSH deduplication regression scenario**," not "eliminated all false positives."

## Project references

- [Architecture](../architecture/soc-architecture.md)
- [Detection inventory](../detection-rules/detection-explanations.md)
- [Evidence index](../evidence/README.md)
- [Lessons learned](../lessons-learned.md)
