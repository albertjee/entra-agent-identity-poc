# Entra Agent Identity PoC

**Zero Trust controls for AI agent identities in Microsoft Entra ID**

By Albert Jee | IAM Consultant | Former Microsoft FastTrack Architect (15 years)

---

## What This Is

A four-script PowerShell proof-of-concept that proves Zero Trust
identity controls work for AI agent identities (Non-Human Identities / NHI)
in Microsoft Entra ID.

This lab demonstrates four discrete architectural claims:

1. A real AI agent authenticates via OAuth 2.0 client credentials
2. A Conditional Access policy blocks the agent at the identity layer
3. CAE revokes an active agent token in near real-time
4. An audit trail documents the kill and confirms CA evaluation occurred

Companion article series: **Zero Trust for AI — Your AI Agent Won't Stop. Zero Trust Will.**
Available in the `/docs` folder.

---

## Prerequisites

- Microsoft Entra ID P2 license
- Microsoft Entra Workload ID Premium (tenant-level capability)
- A registered test App Registration (Service Principal)
- Microsoft.Graph PowerShell module (v1.0)
- Microsoft.Graph.Beta module (Script 4 Part A only)
- Security Administrator or equivalent role for the operator account

Full prerequisites are documented in each script header.

---

## How to Run

```powershell
# 1. Clone the repo
git clone https://github.com/albertjee/entra-agent-identity-poc.git
cd entra-agent-identity-poc

# 2. Run scripts in sequence — same PowerShell session
.\Script1-HealthyAgentBaseline.ps1
.\Script2-InstructionDriftBlock.ps1
.\Script3-LoopBurnKillSwitch.ps1
.\Script4-PostMortemAudit.ps1
```

The shared disclaimer module (`Show-PoCDisclaimer.ps1`) loads automatically
when each script runs. You do not need to run it directly.

---

## Verify File Integrity

Before running any script, verify the SHA-256 hashes match the
published values in `/integrity/CHECKSUMS.md`:

```powershell
Get-FileHash Show-PoCDisclaimer.ps1 -Algorithm SHA256
Get-FileHash Script1-HealthyAgentBaseline.ps1 -Algorithm SHA256
Get-FileHash Script2-InstructionDriftBlock.ps1 -Algorithm SHA256
Get-FileHash Script3-LoopBurnKillSwitch.ps1 -Algorithm SHA256
Get-FileHash Script4-PostMortemAudit.ps1 -Algorithm SHA256
```

Compare the output against `/integrity/CHECKSUMS.md`.
If any hash does not match, do not run the script.

---

## Repository Structure

```
entra-agent-identity-poc/
│
├── README.md
├── LICENSE
│
├── Show-PoCDisclaimer.ps1            ← Shared disclaimer module
├── Script1-HealthyAgentBaseline.ps1  ← OAuth 2.0 baseline proof
├── Script2-InstructionDriftBlock.ps1 ← CA location policy block
├── Script3-LoopBurnKillSwitch.ps1    ← CAE kill switch
├── Script4-PostMortemAudit.ps1       ← Post-mortem audit trail
│
├── /docs
│   ├── ZeroTrustForAI-Part1.pdf      ← Companion article: Part 1
│   └── ZeroTrustForAI-Part2.pdf      ← Companion article: Part 2
│
└── /integrity
    ├── CHECKSUMS.md                  ← Current SHA-256 hashes
    └── CHECKSUMS_HISTORY.md          ← Append-only hash history
```

---

## Important Notes

- **Test tenant only.** Never run this PoC in a production environment.
- **Beta 1.0 — Pre-Production.** Not hardened for enterprise scale.
- **Managed Identities** are out of scope. CAE and Conditional Access
  for Workload Identities do not currently support Managed Identities.
- REST/JSON variants are planned for a future release.

---

## About the Author

Albert Jee is an independent IAM consultant and former Microsoft
FastTrack Architect with fifteen years of experience designing
enterprise identity and access management solutions.

He specializes in Zero Trust architecture, Microsoft Entra ID,
Conditional Access policy design, and cloud identity security.

*Available for consulting engagements and advisory roles.*
*Connect on LinkedIn: linkedin.com/in/albertjee*

---

© 2026 Albert Jee. All rights reserved.
Licensed under the MIT License — see `LICENSE` for details.
