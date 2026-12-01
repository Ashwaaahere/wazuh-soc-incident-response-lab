# Evidence Acquisition, Integrity and Limitations

## Purpose and scope

Week 5 preserved **working copies** of relevant Wazuh archives and Ubuntu SSH records to support the three incident case studies. These were live-system collections, **not** full-disk forensic images or a formal legal chain-of-custody process. The logs include unrelated lab events; publishing them in full is unnecessary and may expose host or user identifiers.

## Recorded working-copy inventory

All timestamps in UTC unless specified.

| Item | Evidence type and preservation | SHA-256 of preserved working copy |
| --- | --- | --- |
| November 29 Wazuh alert archive | `ossec-alerts-29.json` copied using `cp -p` to SOC evidence working directory; manifest created 2026-11-30 23:56:32 | `0e901584f52709a637f69a59c4ad38f43496462af3c661e4eb3212a21d450b72` |
| Ubuntu authentication log | `auth.log` copied using `cp -p` to Ubuntu evidence working directory; manifest created 2026-11-30 23:55:14 | `b44821bec025bdd136ed146c29c9405bf6f447d50f8c9dc49f5b58dc2c980595` |
| Ubuntu SSH journal text export | Time-bounded `journalctl -u ssh --utc --no-pager -o short-iso-precise` rendering, approximately 18:50–19:25 UTC on Nov 29 | `14b98c161fbadc6a2e04b724c66172cfb07c3a39193c0e779630a13bac1fd309` |
| December 1 Wazuh alert archive | `ossec-alerts-01.json` preserved after SSH log-source tuning; manifest created 2026-12-01 00:53:07 | `c30048379b753c02c48a70488f67eb52fc90bdd076ae74e4c84bd66701f66e15` |

These digests are **recorded values from the lab notes**, not newly computed GitHub checksums. Before citing them as current file-integrity checks, verify the corresponding files again on the relevant lab devices.

## Integrity interpretation

### Stable source compared with copied artifact

The preserved November 29 Wazuh archive was reported to match its source SHA-256 at acquisition. This supports byte-for-byte consistency **at the time checked**; it does not authenticate the earlier generation of every event.

### Live, append-growing source

During December 1 collection, the source Wazuh archive continued growing. The recorded check was:

- Preserved copy: **1,740,142 bytes**; copied archive SHA-256 as shown above.
- Live source at comparison: **1,746,092 bytes**, or **5,950 bytes** larger.
- A byte-for-byte comparison limited to the preserved copy's length found no differences.

The differing whole-file source and copy hashes were therefore consistent with source growth, rather than evidence of copy corruption, **for that comparison**. The source's later state can differ further. Preserve the copied artifact without overwriting it.

### Journal export limitation

`ssh-journal.txt` is a textual extract of selected journal entries. It is not the native binary journal and cannot support claims requiring complete journal metadata or all log sources.

## Source correlation

### IR-LAB-003

Reconstruct SSH connections by a combination of sshd PID, client source port and time. The original Wazuh frequency-five alert corresponded to **three unique connections** because journald and auth.log produced overlapping messages. Subsequent filtering of sshd from journald collection and a controlled five-connection retest provided bounded validation of the correction.

### IR-LAB-004

Triangulate FIM event time/path with file metadata, `sudo` journal and Cron/systemd execution state. File creation in a persistence-capable directory is **not** proof of a running scheduled job or enabled service.

### IR-LAB-005

Correlate Sysmon Event 1 (process creation), Event 13 (Registry SetValue), Wazuh alert time and ProcessGuid. The interactive parent PowerShell wrote the test Registry value; its encoded child process did not. Preserve this distinction in investigative claims.

## Reverification on lab systems

On the correct lab device, an operator can verify the **preserved copy**, not the growing source file:

```bash
sha256sum /path/to/preserved/evidence-file
```

Compare with the hash recorded in its original manifest. A screenshot of this command should crop or redact unrelated paths and identifiers. Avoid changing the preserved copy to prepare a public artifact; instead work from separately labeled derivatives.

## Publication policy

Public case studies may include narrow redacted excerpts, hashes, timelines and screenshots after review. **Do not upload** complete evidence archives, credential-bearing logs, unreviewed Sysmon XML, workstation-specific user paths or screenshots exposing sensitive metadata. Published redactions should be clearly identified and kept separate from preserved originals.

## Limitations

- Collected evidence is scoped by log source, search window and the ability to observe specific events.
- Live log sources can rotate, append or omit events from a particular query.
- SHA-256 confirms equality to a recorded digest when recomputed; it does not independently establish provenance or unbroken custody.
- ATT&CK mappings and Wazuh severity are classification aids, not proof of malicious intent.
- No full-disk image acquisition, malware analysis, packet-capture proof of compromise or automatic production containment is claimed.
