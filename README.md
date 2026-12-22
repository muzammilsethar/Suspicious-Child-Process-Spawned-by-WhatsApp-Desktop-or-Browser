# PKCERT WhatsApp Web & Browser Session Hijacking Detection Rule

A Sigma detection rule built in response to Pakistan National CERT (**PKCERT**) 2026 advisories highlighting Windows endpoint malware and WhatsApp Web/Desktop session hijacking threats.

## Detection Rule (`whatsapp_suspicious_child_process.yml`)

```yaml
title: Suspicious Child Process Spawned by WhatsApp Desktop or Browser
id: 7a3f9b21-4c8e-4d1a-9f6b-2e5d8c1a9042
status: experimental
description: Detects command interpreters or scripting engines spawned by WhatsApp Desktop or web browsers, indicating potential execution of weaponized phishing attachments or session-hijacking payloads.
author: Mohammad Muzamil Sethar
date: 2026/12/22
references:
  - https://pkcert.gov.pk/advisory/26/22.pdf
tags:
  - attack.execution
  - attack.t1204.002
  - attack.credential_access
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\WhatsApp.exe'
      - '\chrome.exe'
      - '\msedge.exe'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Certain enterprise browser management extensions or legitimate IT troubleshooting scripts (tune by ParentCommandLine or specific internal tool paths).
level: high
```

## Usage
This rule can be converted to **Splunk**, **Elastic (KQL)**, or **Microsoft Sentinel** queries using `sigma-cli` or [uncoder.io](https://uncoder.io/).

## Reference
* [PKCERT Advisory 22/2026](https://pkcert.gov.pk/advisory/26/22.pdf)
