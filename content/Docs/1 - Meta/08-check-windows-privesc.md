+++
title = "08 - Check - Windows Privilege Escalation"
+++

**Tasty info:**

- Privileges
- Groups
- Services
- Scheduled tasks
- Installed applications + versions (for public exploits)
- OS version + architecture (for kernel exploits)
- Running processes
- Network info
- Sensitive files / credentials
- Registry

---

# Top 6 (in order)


1) writable service/process binaries
2) unquoted service paths
3) scheduled tasks
4) writable dirs in PATH
5) AlwaysInstallElevated
6) stored creds (cmdkey/Credential Manager/unattend files)

---

1. [ ] Manual comands
    - `whoami /all`
    - [Manual Survey]({{% ref "privilege-escalation-windows.md#manual-survey" %}})
    - [User Attributes Mining (via netexec)]({{% ref "netexec.md#user-account-description" %}})

2. [ ] Run automated survey tools in background
    - [SharpUp, Seatbelt, winPEAS]({{% ref "privilege-escalation-windows.md#sharpup-seatbelt-winpeas" %}})
    - [PrivHound]({{< ref "privhound.md" >}})
    - (Domain) [Bloodhound]({{% ref "bloodhound.md" %}})

3. [ ] Look for interesting files on the server that may have credentials or other sensitive info.
    - [Credential Hunting]({{% ref "finding-creds.md" %}})
    - [Credential Hunting in Other Files]({{% ref "finding-creds.md#searching" %}})
    - [Dumping Hashes / Credentials]({{% ref "netexec.md#registry-secrets---sam-and---lsa" %}})
    - [Mimikatz]({{% ref "mimikatz.md" %}})
