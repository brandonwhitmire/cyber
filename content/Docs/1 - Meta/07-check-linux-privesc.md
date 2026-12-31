+++
title = "07 - Check - Linux Privilege Escalation"
+++

**Tasty info:**

- Sudo rights (`sudo -l`) + SUID/SGID binaries
- Group memberships (docker, lxd, disk, adm, shadow, wheel)
- File capabilities
- Cron jobs + writable scripts / services
- Installed packages + versions (public exploits)
- Kernel + distro version (kernel exploits)
- Running processes + command-line args
- Network info + NFS shares (`no_root_squash`)
- Credentials in env, history, and config files

---

# Top 6 (in order)

1) `sudo -l` / sudo version (NOPASSWD, known-vuln sudo)
2) SUID/SGID binaries
3) Capabilities (`cap_setuid` etc.)
4) Cron jobs: writable scripts, wildcards, PATH abuse
5) Writable files/dirs that root executes, writable PATH entries
6) Creds in configs/history/env, then kernel version (last resort)

---

1. [ ] Get [`penelope` shell]({{% ref "shells.md#handler" %}})

2. [ ] [Manual commands: `sudo -l` or `sudo --version`]({{% ref "privilege-escalation-linux.md#manual-survey" %}})
    - Access rights sudo/SUID/SGID -> cross-check [GTFOBins](https://gtfobins.github.io/) + [Writable and SUID/SGID Files]({{% ref "nice-commands-linux.md#writable-and-suidsgid-files" %}})
    - [Privileged Groups]({{% ref "security-contexts-linux.md#groups" %}}) + [Capabilities]({{% ref "privilege-escalation-linux.md#capabilities" %}})

3. [ ] Run automated scanners in background.
    - [LinPEAS]({{% ref "privilege-escalation-linux.md#linpeas" %}})
        - [RootHound]({{% ref "privilege-escalation-linux.md#roothound" %}}): parse the LinPEAS output visual graph
    - [`pspy`: process monitor]({{% ref "privilege-escalation-linux.md#pspy" %}})
    - `./lse.sh -i -l1 2>&1 | tee "/tmp/lse_<TARGET>.txt"`

4. [ ] [Hunt for credentials]({{% ref "finding-creds.md#linux" %}}): env, history, config files (`/opt`, web app configs), logs, try username or `password` as password for `su`
