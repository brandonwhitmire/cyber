+++
title = "04 - Check - SMB Enumeration"
+++

### Unauthenticated Enumeration

1. [ ] [Attempt **null/anonymous session** (no creds)]({{% ref "netexec.md#basic-enumeration" %}}) and list available shares, users, groups, OS info, password policy

### Share Content Inspection

2. [ ] [Browse accessible shares for sensitive content]({{% ref "smb-cifs-rpc.md" %}})
        - Look for scripts, backups, config files, and hardcoded credentials
