# Wazuh SOC Server — Deployment and Verification

## Scope

This is a **reproducibility-oriented account** of the lab's architecture and validation, not a claim that every original installation command was preserved. The technical exercises used Wazuh **4.14.10** on an Ubuntu Server 24.04 LTS guest running under VirtualBox.

For current supported installation commands, use [official Wazuh installation documentation](https://documentation.wazuh.com/current/installation-guide/index.html) and select a supported version rather than assuming the originally tested commands remain unchanged.

## Lab components

| Layer | Observed implementation |
| --- | --- |
| SOC host | Windows 11 computer running Oracle VirtualBox |
| SOC guest | Ubuntu Server 24.04 LTS VM |
| VM resources | 4 vCPUs and 8 GB RAM allocated during the lab |
| Wazuh stack | Manager, Indexer, Dashboard, Filebeat on the SOC VM |
| Isolated lab IP | `10.10.10.10` |
| VirtualBox host-only management IP | `192.168.56.10` |
| VirtualBox NAT IP | `10.0.2.15` |
| Lab network | `10.10.10.0/24`, isolated physical Netgear Ethernet switch |

These private IPs describe the original test network. **Reusers should substitute addresses appropriate to their own isolated network.**

## Conceptual deployment process

1. Create an Ubuntu Server 24.04 VM in VirtualBox with adequate CPU, RAM and disk for the all-in-one Wazuh stack.
2. Configure the VM's lab-facing Ethernet interface separately from the host-only management and NAT interfaces. Avoid routing authorized test traffic to untrusted networks.
3. Assign the SOC VM a static IP on an isolated subnet. Confirm that intended monitored endpoints can reach the SOC VM.
4. Follow the Wazuh installation guide for the chosen version to deploy its Indexer, Manager, Dashboard and Filebeat components and initialize certificates.
5. Set strong unique administrator credentials and protect the generated installation artifacts. Never commit passwords, private keys or all-in-one installer archives to source control.
6. Verify manager, indexer, dashboard and Filebeat services are running before enrolling endpoints.
7. Install the appropriate Wazuh agents on the Ubuntu and Windows targets; validate their registration and event collection separately.

## Non-destructive verification commands

Run these **on the Wazuh SOC Ubuntu VM**, not an endpoint:

```bash
sudo systemctl is-active wazuh-manager wazuh-indexer wazuh-dashboard filebeat
sudo /var/ossec/bin/agent_control -l
hostname -I
```

In the final Week 6 verification, all four services were reported **active**. The manager showed the local server and registered agents 001, 002 and 003; remote agents were **disconnected at that moment** because not all lab endpoints were running. The server's three IPv4 addresses were `10.10.10.10`, `192.168.56.10` and `10.0.2.15`.

A registered agent is not necessarily currently connected. Verify heartbeat/state and recent events before claiming live monitoring.

## Network and access separation

- **Lab Ethernet:** Wazuh agent telemetry from the isolated monitoring endpoints to the Manager. Kali-generated SSH traffic targeted the Ubuntu endpoint directly.
- **Host-only interface:** Dashboard/administrative access from the Windows host, using HTTPS.
- **NAT interface:** Separate networking for VM package access when needed; not part of the attack-test route.

The original SOC was accessed via `https://192.168.56.10` from the host. Treat the HTTPS certificate, credentials and management access as sensitive.

## Lab-specific paths

The following are relevant Wazuh paths for this deployment; do not copy their contents wholesale to a public repository:

- `/var/ossec/etc/rules/local_rules.xml` — custom detection rules
- `/var/ossec/logs/alerts/alerts.json` — active alert records
- `/var/ossec/logs/alerts/<year>/<month>/` — archived alert files

Investigations of the November 29 and December 1 exercises used preserved **working copies** of selected logs, with SHA-256 records. See [Evidence methodology](../forensics/evidence-methodology.md).

## Success criteria

A reproducer should independently verify: (1) all stack components are operational; (2) agents register and connect when powered on; (3) one benign SSH authentication event and one selected FIM/Sysmon event reach the manager; (4) the event is searchable in the Dashboard; and (5) rules produce the intended alerts without unexamined duplicate counting.

**Do not treat these steps as a production deployment hardening guide.** A production SOC needs access control, patching, backup/retention policies, secure time sync, monitoring of the SOC itself and capacity planning beyond this instructional lab.
