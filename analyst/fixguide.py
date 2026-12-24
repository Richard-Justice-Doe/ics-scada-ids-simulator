"""
Curated, plant-safe fix guidance for each kind of scanner finding.

Small local models give generic or wrong advice ("encrypt Modbus", "disable the
endpoint mapper" for NetBIOS). Each finding is matched to a vetted entry here
and the entry is given to the model with the finding, so its suggestions start
from guidance an OT engineer would sign off on. The rule-based review uses the
same entries directly.

Every entry: the safe first step (what to do this week), the lasting fix, what
to check so nothing breaks, and the standard it maps to. Matching is by finding
title/category/port, most specific first.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Guide:
    key: str
    pattern: str          # regex on the finding title (case-insensitive)
    first_step: str       # safe, quick, reversible
    lasting_fix: str
    check_first: str      # what to confirm before changing anything
    reference: str
    ports: tuple[int, ...] = ()

    def matches(self, finding: dict) -> bool:
        if self.ports and int(finding.get("port") or 0) not in self.ports:
            return False
        return re.search(self.pattern, str(finding.get("title", "")), re.IGNORECASE) is not None

    def as_dict(self) -> dict:
        return {"key": self.key, "first_step": self.first_step, "lasting_fix": self.lasting_fix,
                "check_first": self.check_first, "reference": self.reference}


GUIDES: tuple[Guide, ...] = (
    # ------------------------------------------------------------ vulnerabilities
    Guide("kev-cve", r"\[KEV\]",
          "Restrict who can reach the affected service (firewall/ACL to named hosts only) today; this is being "
          "used by attackers now.",
          "Apply the vendor's fixed version or mitigation from the advisory in the next maintenance window.",
          "Confirm the exact firmware/software version on the device and read the vendor advisory for "
          "OT-specific install notes.",
          "CISA KEV / BOD 22-01; IEC 62443-2-3 (patch management)"),
    Guide("cve", r"^(CVE-\d|[A-Z]+-\d{4}-\d+:)",
          "Limit network access to the affected service to the hosts that need it.",
          "Plan the vendor update in a maintenance window; for OT devices follow the vendor's validated "
          "firmware path.",
          "Check the vendor advisory: many CVEs need a specific configuration to be exploitable.",
          "IEC 62443-2-3; NIST SP 800-82r3 6.2"),
    Guide("firmware-advisory", r"curated advisory",
          "Restrict network access to the controller to engineering and HMI hosts.",
          "Upgrade firmware per the vendor advisory during a planned outage, with a tested backup of the project.",
          "Take a full backup of the controller program and configuration before any firmware change.",
          "IEC 62443-2-3; vendor PSIRT advisory"),
    # ----------------------------------------------------------- industrial
    Guide("modbus-noauth", r"Modbus/TCP has no authentication",
          "Allow TCP 502 only from the HMI/SCADA and engineering workstations (switch ACL or firewall rule).",
          "Put the controllers in their own zone behind an industrial firewall with Modbus-aware rules "
          "(e.g. allow reads from the historian, writes only from the HMI); keep the passive sensor watching writes.",
          "List every legitimate Modbus client first (HMI, historian, engineering PC); the passive sensor's "
          "baseline shows them.",
          "IEC 62443-3-3 SR 5.1 (zones and conduits); NIST SP 800-82r3 5.2"),
    Guide("modbus-read", r"Unauthenticated holding-register read",
          "Same as Modbus exposure: restrict TCP 502 to known clients.",
          "Zone and conduit design with an industrial firewall; Modbus cannot add authentication itself.",
          "Do not try to 'secure' Modbus on the device; legacy PLCs do not support it.",
          "IEC 62443-3-3 SR 5.1"),
    Guide("ics-protocol", r"Industrial protocol reachable",
          "Restrict the protocol port to the engineering workstation and HMI that use it.",
          "Move controllers into a dedicated OT zone; allow the protocol only through the industrial firewall "
          "conduit; enable the controller's access-protection / CPU password where supported.",
          "Confirm which engineering tools and HMIs use this protocol before blocking it.",
          "IEC 62443-3-3 SR 5.1, SR 1.1; NIST SP 800-82r3"),
    Guide("default-password", r"Default password risk",
          "Log in with the site's credentials and confirm the factory password was changed; if not, change it "
          "now and record it in the site's password vault.",
          "Use individual accounts where the device supports them, disable unused services (telnet, FTP, web "
          "admin on the plant network) and allow management only from engineering hosts.",
          "Check that no HMI, historian or vendor tool logs in with the old password before changing it, or "
          "those connections will stop.",
          "IEC 62443-3-3 SR 1.5 (authenticator management), SR 1.1; NIST SP 800-82r3 6.2.1"),
    # ------------------------------------------------- seen in traffic captures
    Guide("internet-inbound", r"used from the internet",
          "Block the port at the site firewall now; this controller is reachable from anywhere.",
          "Provide remote access only through a VPN or DMZ jump host with MFA; nothing on the internet should "
          "reach industrial protocols directly.",
          "Check whether a vendor or integrator uses this path for remote support, and give them the jump host "
          "instead before blocking.",
          "IEC 62443-3-3 SR 5.1, SR 1.13; CISA remote access guidance"),
    Guide("internet-outbound", r"talks to the internet",
          "Find out what the traffic is (vendor cloud, updates, remote support) from the addresses involved.",
          "Route needed services through the DMZ (update server, historian replica) and block direct internet "
          "access from the control network.",
          "Confirm with operations which cloud or vendor services are in use before blocking anything.",
          "IEC 62443-3-3 SR 5.1, SR 5.2; NIST SP 800-82r3 5.2"),
    Guide("ot-commands", r"Modbus writes? |engineering command|program or mode command|restart communications|"
                         r"listen-only|diagnostics command|outside its safe range",
          "Ask operations whether this was planned work by an approved engineer or HMI; if not, treat it as an "
          "incident and keep the capture as evidence.",
          "Allow writes and engineering commands only from approved hosts at an industrial firewall, and list "
          "those hosts as authorized_writers in site.toml so the sensor alerts on any other writer.",
          "Check the source host's owner and whether a maintenance window was open at that time.",
          "IEC 62443-3-3 SR 2.1, SR 5.1; MITRE ATT&CK for ICS T0855, T0843, T0816"),
    Guide("ot-recon", r"scanning pattern|identification read|request flood",
          "Identify the source host and its owner; isolate it if it is not an approved scanner or tool.",
          "Allow Modbus only from known clients and keep the passive sensor alerting on new clients.",
          "Check whether an approved vulnerability scan or a misconfigured HMI was running at the time.",
          "MITRE ATT&CK for ICS T0846, T0888, T0814; IEC 62443-3-3 SR 5.1"),
    Guide("identity", r"Device identity disclosed",
          "Usually acceptable once the device is reachable only from trusted hosts.",
          "Restrict access to the device (the identity read cannot normally be turned off).",
          "No change on the device needed.",
          "IEC 62443-3-3 SR 4.1"),
    # ------------------------------------------------------------ IT services
    Guide("telnet", r"Telnet", "Block TCP 23 at the network except from a jump host, if it must stay.",
          "Disable Telnet and use SSH; for devices without SSH, reach them only through an authenticated jump host.",
          "Check that no HMI or maintenance script logs in over Telnet.",
          "IEC 62443-3-3 SR 4.1 (confidentiality); CIS Control 4"),
    Guide("ftp", r"\bFTP\b", "Restrict TCP 21 to the engineering workstation.",
          "Disable FTP or replace it with SFTP; many PLCs/HMIs only need FTP during project transfer, so "
          "enable it only for that window.",
          "Confirm whether the device uses FTP for project, recipe or log transfer.",
          "IEC 62443-3-3 SR 4.1"),
    Guide("http-mgmt", r"Unencrypted web management|HTTP Basic", "Restrict the web port to management hosts.",
          "Enable HTTPS on the device (or front it with a TLS proxy), change default passwords, turn off the "
          "web interface if it is not used.",
          "Some HMIs/PLCs use their web server for operator screens; check before turning it off.",
          "IEC 62443-3-3 SR 1.1, SR 4.1"),
    Guide("tls-old", r"Outdated encryption", "No urgent network change needed.",
          "Disable TLS 1.0/1.1 and old ciphers in the service configuration or update the firmware.",
          "Check that old clients (HMIs, historians) still connect after the change, in a test window.",
          "NIST SP 800-52r2"),
    Guide("smb", r"\bSMB\b|file sharing", "Allow TCP 445 only between hosts that share files (e.g. HMI to historian).",
          "Disable SMBv1, require SMB signing, keep Windows patched, and remove unused shares.",
          "List which applications copy files over SMB (backups, historian exports) before blocking.",
          "CIS Microsoft Windows Benchmark; Microsoft security baseline"),
    Guide("rdp", r"\bRDP\b|Remote Desktop", "Allow TCP 3389 only from a jump host.",
          "Require Network Level Authentication, MFA on the jump host, and lockout after failed logins; "
          "keep Windows patched.",
          "Confirm who uses RDP for remote support (vendors, on-call) and give them the jump host instead.",
          "CISA remote access guidance; IEC 62443-3-3 SR 1.13"),
    Guide("vnc", r"\bVNC\b", "Block VNC ports at the network except from a jump host.",
          "Require a strong VNC password or remove VNC; use the jump host for remote viewing.",
          "Check whether operators or vendors use VNC to view HMI screens.",
          "IEC 62443-3-3 SR 1.1, SR 1.13"),
    Guide("msrpc", r"Microsoft RPC", "Allow TCP 135 only within the Windows hosts that need it (domain members).",
          "Keep the Windows firewall on with the domain profile; do not expose RPC across zones.",
          "Windows needs RPC internally; restrict it at the network, do not disable the service.",
          "Microsoft security baseline"),
    Guide("netbios", r"NetBIOS", "Block TCP/UDP 137-139 between zones.",
          "Disable NetBIOS over TCP/IP on the adapter where nothing needs it (modern Windows uses DNS and SMB on 445).",
          "Check for very old devices or applications that still browse by NetBIOS name.",
          "CIS Microsoft Windows Benchmark"),
    Guide("database", r"Redis|MongoDB|Elasticsearch|Memcached",
          "Firewall the database port to its application servers only.",
          "Enable authentication and TLS, and bind the service to the application network.",
          "Find every application that connects before restricting.",
          "CIS Benchmarks for the product"),
    Guide("docker", r"Docker API", "Block TCP 2375 immediately.",
          "Disable the TCP socket or require mutual TLS.", "Check CI/CD or management tools using the API.",
          "CIS Docker Benchmark"),
    Guide("dns", r"\bDNS\b", "No action if this is your router or DNS server.",
          "Make sure it answers only internal clients and is not an open resolver from outside.",
          "Confirm this device is meant to be a DNS server.", "CIS Control 9"),
    # --------------------------------------------------------------- inventory
    Guide("unknown-device", r"Unknown device",
          "Identify the owner (MAC vendor, hostname, switch port) and add it to the asset inventory.",
          "Keep the inventory current; unknown devices on control networks should be removed or moved to their own zone.",
          "Do not unplug anything on a running plant before operations confirms what it is.",
          "IEC 62443-2-1 (asset inventory); CIS Control 1"),
    Guide("found-only", r"Device found \(no common services",
          "Identify the device; a thorough scan checks more ports.", "Add it to the inventory.",
          "No change needed until it is identified.", "CIS Control 1"),
    Guide("service-reachable", r"service reachable",
          "Confirm the service is needed; if not, restrict or disable it.",
          "Allow it only from the hosts that need it.", "Check dependent systems first.", "CIS Control 4"),
)


def guide_for(finding: dict) -> Guide | None:
    """Most specific guide for a finding, or None."""
    for guide in GUIDES:
        if guide.matches(finding):
            return guide
    return None
