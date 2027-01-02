+++
title = "01 - Check - Initial Enumeration"
+++

## Initial Setup

1. [ ] Tasty Setup:

```bash
# Unzip rockyou.txt wordlist
pushd /usr/share/wordlists/ && sudo gunzip rockyou.txt.gz ; popd
# System update and install some packages
sudo apt update -y
sudo DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a apt install -y --fix-missing flameshot ripgrep sshpass golang pocl-opencl-icd ntpsec-ntpdate autorecon penelope bloodyad docker.io docker-compose rustscan lftp obsidian seclists curl dnsrecon enum4linux feroxbuster gobuster impacket-scripts nbtscan nikto nmap onesixtyone oscanner redis-tools smbclient smbmap snmp sslscan sipvicious tnscmd10g whatweb
sudo apt autoremove -y
# Update locate DB
sudo updatedb
# Artifacts folder
mkdir ~/my_data
ln -s ~/cyber-tools/tools/ ~/tools
echo 'cd ~/my_data' >> ~/.bashrc
echo 'cd ~/my_data' >> ~/.zshrc
# Penelope shell auto-safe mode
echo "alias penelope='penelope --oscp-safe'" >> ~/.bashrc
echo "alias penelope='penelope --oscp-safe'" >> ~/.zshrc
sudo bash -c "echo \"alias penelope='penelope --oscp-safe'\" >> /root/.bashrc"
sudo bash -c "echo \"alias penelope='penelope --oscp-safe'\" >> /root/.zshrc"
# Manual tool installs
curl -LsSf --connect-timeout 3 https://astral.sh/uv/install.sh | sh && curl -LsSf --connect-timeout 3 https://astral.sh/uv/install.sh | sudo sh
sudo rm -f /usr/local/bin/nxcblast ; sudo wget -q https://raw.githubusercontent.com/brandonwhitmire/nxcblast/main/nxcblast.py -O /usr/local/bin/nxcblast && sudo chmod +x /usr/local/bin/nxcblast
git clone https://github.com/brandonwhitmire/cyber-tools.git $HOME/cyber-tools
"$HOME/cyber-tools/tools.sh" --install
# Source the shell
. "$HOME/.zshrc"
```

**tmux**

![[tmux#Setup]]

**BloodHound**

![[bloodhound#Setup]]

**Metasploit**

![[metasploit#Setup]]

### Active Recon

1. [ ] [Responder in Analyze mode]({{% ref "protocol-poisoners.md#passive" %}}) to passively capture hashes and hosts

2. [ ] Host Discovery
    - [`nxc smb` or `nxc ssh` quick sweep (no creds)]({{% ref "netexec.md#basic-enumeration" %}})
    - [ICMP sweep ping or fping]({{% ref "scanning.md#ping-sweep" %}})

3. [ ] [NMAP All Ports (TCP + UDP)]({{% ref "nmap.md#quickstart" %}})
    - `autorecon --verbose --target-timeout 20 --timeout 20 --exclude-tags top-100-udp-ports --nmap-append "--min-rate 2000 --min-parallelism 100" --output autorecon <TARGET>`
        - `kill` any long-hanging child processes of `autorecon`

4. [ ] Check for vulnerabilities in discovered services / service versions.
    - Search ExploitDB: `searchsploit --nmap <NMAP_XML>`
    - Search for `site:github.com <Service> <Version> exploit|rce`

5. [ ] [`nxcblast` sweep with ALL PROTOCOLS]({{% ref "netexec.md#protocol-spraying" %}}) and check for **anonymous** logons
