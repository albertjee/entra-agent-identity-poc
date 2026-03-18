# SHA-256 Integrity Checksums

**Release:** Beta 1.0
**Date:** 2026-03-18

Verify these hashes before running any script:

```powershell
Get-FileHash <filename> -Algorithm SHA256
```

| File | SHA-256 |
|------|---------|
| `Show-PoCDisclaimer.ps1` | `59936df573e8daff13b99785b3e74286132bad0137aab4b37fba3681b34a682b` |
| `Script1-HealthyAgentBaseline.ps1` | `5f6d69bc2f67c3a47bedab0decc055570f2c23c2be3bf1e2af6ba10b6dff941d` |
| `Script2-InstructionDriftBlock.ps1` | `da2fff9061c417822adfce209a59828f7de1fe315e56dd749b69af2cdde3d16d` |
| `Script3-LoopBurnKillSwitch.ps1` | `28c000bbac54bdf038e0cb47aa8681450cfb640e07fad28c093e20cbd30d18a2` |
| `Script4-PostMortemAudit.ps1` | `4e9e49fc9461fcd84534529810070dbe280abcec034e3567dcdfb3aef98a96af` |

---

If any hash does not match, do not run the script.
Download a fresh copy from the official repository:
https://github.com/albertjee/entra-agent-identity-poc
