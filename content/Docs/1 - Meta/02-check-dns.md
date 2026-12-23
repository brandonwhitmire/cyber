+++
title = "02 - Check - DNS Enumeration"
+++

## DNS Enumeration

### Active Recon

1. [ ] [Attempt zone transfer]({{% ref "dns.md#enumeration" %}})

2. [ ] Enumerate [Record Types]({{% ref "dns.md#enumeration" %}}) (A, AAAA, MX, TXT, SRV, NS)
    - Run PTR/reverse lookups against discovered IP ranges

3. [ ] (Internal) Check LLMNR/NBT-NS
    - [LLMNR & NBT-NS Poisoning]({{% ref "dns.md#llmnr-nbt-ns" %}})
    - If enabled and no SMB signing: run [Responder]({{% ref "protocol-poisoners.md" %}})
