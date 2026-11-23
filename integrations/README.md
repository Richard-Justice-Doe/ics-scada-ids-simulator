# SIEM and endpoint integration

Network sensors see attacks on the wire. Most OT intrusions start on a
**Windows HMI, engineering workstation or jump host**, so cover those too.

## 1. Wazuh (SIEM + endpoint agent, open source)

**Sensor alerts into Wazuh**

1. Install a Wazuh agent on the sensor host.
2. Merge [wazuh/ossec-agent.conf.xml](wazuh/ossec-agent.conf.xml) into the agent's `ossec.conf`
   (fix the log paths to where your sensor writes them).
3. Copy [wazuh/local_rules.xml](wazuh/local_rules.xml) to the manager as
   `/var/ossec/etc/rules/ics_ids_rules.xml` and restart `wazuh-manager`.
4. Check it parses: on the manager run `/var/ossec/bin/wazuh-logtest` and paste
   a line from `alerts.jsonl`. It should match rule 100500 or higher.

The rules map our severities to Wazuh levels (CRITICAL 13, HIGH 10, MEDIUM 7).
They raise level 14 for any honeypot touch, and for one source triggering
three or more different ICS alerts within 10 minutes (a multi-stage intrusion).

**Alternative without an agent:** set `ICS_SYSLOG_HOST` in the sensor `.env`
to the Wazuh manager (or any SIEM). Every alert at or above
`ICS_NOTIFY_MIN_SEVERITY` is then sent as a JSON syslog message.

## 2. Windows OT hosts: Sysmon + Wazuh agent

On every HMI, engineering workstation, historian and jump host:

1. Install **Sysmon** (Microsoft Sysinternals) with a maintained config, such as
   SwiftOnSecurity `sysmon-config` or Olaf Hartong `sysmon-modular`.
   Test it on one HMI first, because a heavy config can load older hardware.
2. Install the **Wazuh agent** and collect the Sysmon channel:

   ```xml
   <localfile>
     <location>Microsoft-Windows-Sysmon/Operational</location>
     <log_format>eventchannel</log_format>
   </localfile>
   ```

3. Turn on Windows audit policy for logon events (4624/4625), process creation
   with command line (4688), service installs (7045) and USB/PnP device events.

What to alert on (for OT hosts these are rarely benign):

| Signal | Why it matters |
| --- | --- |
| New remote-access tool (AnyDesk, TeamViewer, ngrok, RMM agents) | Common way into OT |
| Logon to an HMI from a new source host or at an unusual hour | Stolen credentials |
| New service or scheduled task | Persistence |
| PowerShell or `cmd` spawned by the HMI / SCADA application | Exploitation |
| Engineering software (project download tools) started off-hours | Unauthorized logic change |
| USB mass-storage insertion | Malware introduction |

## 3. Vulnerability scanning of IT-side assets

Use the `scanner/` tool for the OT assets it understands. For Windows/Linux
servers, jump hosts and the IT/OT DMZ, add a credentialed scanner such as
**Greenbone/OpenVAS**. Credentialed scans find missing patches that a network
scan cannot see. Never point a general-purpose IT scanner at PLCs: its probes
can crash them.
