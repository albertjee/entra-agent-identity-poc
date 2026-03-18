# =============================================================================
# Script3-LoopBurnKillSwitch.ps1
# Entra Agent Identity PoC — Script 3 of 4: Loop-and-Burn Kill Switch
#
# Author:    Albert Jee
#            IAM Consultant | Former Microsoft FastTrack Architect (15 years)
#            medium.com/@albertjee | linkedin.com/in/albertjee
#
# Copyright: © 2026 Albert Jee. All rights reserved.
#
# License:   For educational and proof-of-concept use only.
#            Not licensed for production deployment without independent
#            review, modification, and validation by a qualified engineer.
#
# Version:   Beta 1.0 | Pre-Production
# Series:    Zero Trust for AI — Entra Agent Identity PoC
# Companion: "Your AI Agent Won't Stop. Zero Trust Will."
#            medium.com/@albertjee
# GitHub:    github.com/albertjee/entra-agent-identity-poc
# =============================================================================
#
# PURPOSE:
#   This script proves that CAE (Continuous Access Evaluation) can revoke
#   an active AI agent token in near real-time when a risk signal is raised
#   against the agent's Service Principal — without physical access to the
#   compute node running the agent.
#
#   This is Claim #3 of the four-claim scorecard:
#   "CAE can revoke an active agent token in near real-time on a risk
#    signal, without physical access to the compute node."
#
#   This is the direct architectural answer to both incidents in Part 1:
#   - Summer Yue's agent: no out-of-band revocation path existed
#   - The LangChain loop: no token expiry policy or circuit breaker existed
#   Both could have been stopped by this mechanism if it had been configured.
#
# CRITICAL DISTINCTION — MANUAL vs AUTOMATED DETECTION:
#   This script PROVES the kill switch mechanism works. The risk signal
#   is MANUALLY INJECTED by running Confirm-MgRiskyServicePrincipalCompromised.
#   That is intentional for a PoC — it isolates and proves the revocation
#   mechanism independently of detection.
#
#   In PRODUCTION, the risk signal would ideally be generated automatically
#   by Entra ID Protection detecting anomalous behavior — unusual IP,
#   unexpected resource access, unfamiliar credential type.
#   Configuring automated detection policies is a separate architectural
#   step covered in the companion article.
#
#   What this script proves: once a risk signal exists — however generated —
#   the revocation is real, fast, and auditable.
#
# MANAGED IDENTITY LIMITATION:
#   CAE does not currently support Managed Identities.
#   This script requires a Service Principal (App Registration).
#   If your organization uses Managed Identities for AI agents, the kill
#   switch demonstrated here does not apply. Your revocation path is
#   disabling the identity in the Entra portal and waiting for token expiry.
#   If an agent is moving at machine speed, your revocation path is moving
#   at human speed. Plan accordingly.
#   See the decision framework in Part 1: medium.com/@albertjee
#
# THIRD-PARTY PLATFORMS:
#   Native Entra ID Protection detects and blocks automatically for Service
#   Principals (with Workload Identities Premium). What it does NOT do
#   natively is complete the full remediation loop: rotating credentials,
#   revoking downstream access, and closing the risk record automatically.
#   Platforms like CyberArk Secure AI Agents and SailPoint Agent Identity
#   Security close that gap. This script proves the revocation half.
#   The full remediation loop requires additional tooling.
#
# WHAT THIS SCRIPT DOES:
#   1. Loads the shared disclaimer module and verifies acknowledgment
#   2. Verifies prerequisites — token from Script 1, Workload ID Premium
#   3. Confirms the CA location policy from Script 2 has been disabled
#   4. Connects as Security Administrator for risk management operations
#   5. Fires the kill switch: flags the Service Principal as Compromised
#   6. Waits for CAE signal propagation (15-90 seconds in Preview)
#   7. Attempts to use the SAME active token from Script 1
#   8. Confirms the token has been revoked (expected: 401 Unauthorized)
#   9. Stores the AgentObjectId for Script 4 post-mortem audit
#  10. Provides lab reset instructions
#
# PREREQUISITES:
#   - Tenant must have Microsoft Entra Workload ID Premium available/configured
#     (This is a tenant-level capability for riskyServicePrincipal APIs,
#      not a per-user entitlement)
#   - IdentityRiskyServicePrincipal.ReadWrite.All scope
#   - Security Administrator or Security Operator role for admin account
#   - Script 1 must have run in this same PowerShell session
#   - Script 2 CA location policy must be DISABLED before running
#   - Microsoft.Graph PowerShell module (v1.0 sufficient for this script;
#      Beta profile NOT required — Confirm-MgRiskyServicePrincipalCompromised
#      is available in v1.0)
#
# GRAPH SCOPES USED (WRITE — SCRIPT 3 ONLY):
#   - IdentityRiskyServicePrincipal.ReadWrite.All
#     (flags the Service Principal as compromised — write operation)
#
# TIMING NOTES:
#   CAE propagation timing varies by tenant and license configuration:
#   - Generally Available (GA) Workload Identities Premium: under 60 seconds
#   - Preview configurations (Q1 2026): up to 90 seconds
#   - If token remains valid after 5 minutes: configuration gap exists
#   - See the 60-Second Test section in the companion article
#
# USAGE:
#   Run Script 1 first (same session, token in memory)
#   Disable Script 2 CA policy before running
#   .\Script3-LoopBurnKillSwitch.ps1
#
# EXPECTED OUTPUT:
#   Kill switch fired: Agent Risk set to HIGH.
#   Waiting for CAE signal propagation...
#   SUCCESS: Token revoked via CAE. The loop is terminated.
#   HTTP Status: 401 Unauthorized (INTENDED RESULT)
#
# LAB RESET AFTER RUNNING:
#   Your test Service Principal will remain flagged as High Risk after
#   this script. Run the reset command below before rerunning the lab:
#   Invoke-MgDismissRiskyServicePrincipal -ServicePrincipalIds $AgentObjectId
#
# =============================================================================

#Requires -Version 5.1

# ── STEP 0: LOAD SHARED DISCLAIMER ───────────────────────────────────────────
$DisclaimerPath = Join-Path $PSScriptRoot "Show-PoCDisclaimer.ps1"

if (-not (Test-Path $DisclaimerPath)) {
    Write-Host ""
    Write-Host "  ERROR: Show-PoCDisclaimer.ps1 not found in $PSScriptRoot" -ForegroundColor Red
    Write-Host "  All PoC scripts must be run from the same directory." -ForegroundColor Red
    Write-Host "  Download the complete repo from:" -ForegroundColor Red
    Write-Host "  github.com/albertjee/entra-agent-identity-poc" -ForegroundColor Red
    Write-Host ""
    exit 1
}

. $DisclaimerPath
Show-PoCDisclaimer -ScriptName "Script 3 — Loop-and-Burn Kill Switch"

# ── STEP 1: CONFIGURATION ─────────────────────────────────────────────────────
# Replace this with your test Service Principal Object ID.
# IMPORTANT: This is the Object ID of the SERVICE PRINCIPAL — not the
# App Registration Client ID. They are different values.
#
# To find the Object ID:
#   Entra ID Admin Center > Enterprise applications >
#   Find your test app > Overview > Object ID
#
# OR via PowerShell:
#   Get-MgServicePrincipal -Filter "displayName eq 'YourAppName'" |
#   Select-Object Id, DisplayName

$AgentObjectId = "your-service-principal-object-id"

# CAE propagation wait time in seconds
# 15 seconds is typical for GA configurations
# Increase to 30-60 for Preview configurations if needed
$PropagationWaitSeconds = 15

# Maximum retry attempts after initial wait
$MaxRetries = 4
$RetryWaitSeconds = 15

# ── STEP 2: CONFIGURATION VALIDATION ─────────────────────────────────────────
if ($AgentObjectId -eq "your-service-principal-object-id") {
    Write-Host ""
    Write-Host "  CONFIGURATION REQUIRED" -ForegroundColor Yellow
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Yellow
    Write-Host "  Replace AgentObjectId with your test Service Principal Object ID." -ForegroundColor White
    Write-Host ""
    Write-Host "  To find it:" -ForegroundColor Gray
    Write-Host "    Entra Admin > Enterprise applications > Your app > Object ID" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Or via PowerShell:" -ForegroundColor Gray
    Write-Host "    Get-MgServicePrincipal -Filter `"displayName eq 'YourAppName'`"" -ForegroundColor Gray
    Write-Host "    | Select-Object Id, DisplayName" -ForegroundColor Gray
    Write-Host ""
    exit 1
}

# ── STEP 3: PRE-FLIGHT — VERIFY SESSION STATE ─────────────────────────────────
Write-Host "  [*] Running pre-flight checks..." -ForegroundColor Cyan
Write-Host ""

# Verify token from Script 1 is in memory
if (-not $global:AccessToken -or -not $global:Headers) {
    Write-Host "  [!] NO TOKEN FOUND IN SESSION MEMORY" -ForegroundColor Red
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
    Write-Host "  Script 3 requires the active token from Script 1." -ForegroundColor Yellow
    Write-Host "  This token must be active to prove CAE revokes it." -ForegroundColor Yellow
    Write-Host "  Run Script 1 in this same PowerShell session and retry." -ForegroundColor Yellow
    Write-Host ""
    exit 1
}

Write-Host "  [+] Token from Script 1 found in session memory." -ForegroundColor Green
Write-Host "  [+] Microsoft Graph v1.0 module sufficient for this script." -ForegroundColor Green
Write-Host ""

# ── SDK AUTHENTICATION SYNC ───────────────────────────────────────────────────
# CRITICAL: Script 1 uses Invoke-RestMethod (raw REST) to obtain the token.
# That populates $global:AccessToken but does NOT authenticate the Graph SDK.
# This block ensures the SDK is connected with the CORRECT scopes.
#
# IMPORTANT: We check not just whether a session EXISTS, but whether it
# contains the required scope. A pre-existing session with different scopes
# will fail at Confirm-MgRiskyServicePrincipalCompromised with 403 Forbidden.

$RequiredScope = "IdentityRiskyServicePrincipal.ReadWrite.All"
$MgCtx = Get-MgContext
$NeedsConnect = $true

if ($MgCtx) {
    if ($MgCtx.Scopes -contains $RequiredScope) {
        Write-Host "  [+] SDK session active with required scope verified." -ForegroundColor Green
        Write-Host "      Scope: $RequiredScope" -ForegroundColor Gray
        Write-Host ""
        $NeedsConnect = $false
    } else {
        Write-Host "  [!] SDK session exists but required scope is missing." -ForegroundColor Yellow
        Write-Host "      Current scopes: $($MgCtx.Scopes -join ', ')" -ForegroundColor Gray
        Write-Host "      Reconnecting with correct scopes..." -ForegroundColor Yellow
        Write-Host ""
    }
} else {
    Write-Host "  [*] No SDK session found. Connecting for risk management operations..." -ForegroundColor Cyan
}

if ($NeedsConnect) {
    try {
        Connect-MgGraph `
            -Scopes $RequiredScope `
            -NoWelcome `
            -ErrorAction Stop
        Write-Host "  [+] SDK session established with required scope." -ForegroundColor Green
        Write-Host ""
    } catch {
        Write-Host "  [!] SDK connection failed: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host "      Ensure your admin account has IdentityRiskyServicePrincipal.ReadWrite.All" -ForegroundColor Gray
        Write-Host "      and that the tenant has Microsoft Entra Workload ID Premium configured." -ForegroundColor Gray
        exit 1
    }
}

# ── STEP 4: PRE-RUN CHECKLIST ─────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host "   PRE-RUN CHECKLIST — CRITICAL BEFORE PROCEEDING" -ForegroundColor Yellow
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Have you completed all of the following?" -ForegroundColor White
Write-Host ""
Write-Host "  [ ] 1. Script 2 CA location policy is DISABLED or DELETED" -ForegroundColor Gray
Write-Host "         If active, Script 3 returns 401 due to location block" -ForegroundColor Gray
Write-Host "         not CAE — and the kill switch test will be invalid" -ForegroundColor Gray
Write-Host ""
Write-Host "  [ ] 2. Tenant has Microsoft Entra Workload ID Premium configured" -ForegroundColor Gray
Write-Host "         This is a tenant-level capability, not a per-user license" -ForegroundColor Gray
Write-Host ""
Write-Host "  [ ] 3. You have NOT closed your PowerShell session" -ForegroundColor Gray
Write-Host "         since running Script 1 (token must be the same)" -ForegroundColor Gray
Write-Host ""
Write-Host "  [ ] 4. AgentObjectId above is the SERVICE PRINCIPAL Object ID" -ForegroundColor Gray
Write-Host "         (not the App Registration Client ID)" -ForegroundColor Gray
Write-Host ""
Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor Yellow
Write-Host ""

$Confirm = Read-Host "  Type YES to confirm all items above and proceed"

if ($Confirm.Trim().ToUpper() -ne "YES") {
    Write-Host ""
    Write-Host "  Checklist not confirmed. Exiting." -ForegroundColor Yellow
    Write-Host "  Complete the pre-run checklist and retry." -ForegroundColor Gray
    Write-Host ""
    exit 0
}

Write-Host ""
Write-Host "  [+] Checklist confirmed. Proceeding with Script 3." -ForegroundColor Green
Write-Host ""

# ── STEP 5: VERIFY SDK SCOPE BEFORE KILL SWITCH ───────────────────────────────
# Final scope check immediately before the kill switch cmdlet.
# Belt-and-suspenders: if scope was lost between the sync block and here,
# catch it now before the cmdlet fails with a silent 403.

Write-Host "  [*] Final scope verification before kill switch..." -ForegroundColor Cyan

$MgCtxFinal = Get-MgContext
if (-not $MgCtxFinal -or $MgCtxFinal.Scopes -notcontains "IdentityRiskyServicePrincipal.ReadWrite.All") {
    Write-Host ""
    Write-Host "  [!] REQUIRED SCOPE NOT PRESENT — CANNOT PROCEED" -ForegroundColor Red
    Write-Host "      IdentityRiskyServicePrincipal.ReadWrite.All is required." -ForegroundColor Yellow
    Write-Host "      Disconnect and reconnect: Disconnect-MgGraph then rerun Script 3." -ForegroundColor Gray
    Write-Host ""
    exit 1
}

Write-Host "  [+] Scope verified: IdentityRiskyServicePrincipal.ReadWrite.All" -ForegroundColor Green
Write-Host ""

    Write-Host "  Common causes:" -ForegroundColor Yellow
    Write-Host "    - Workload Identities Premium not licensed" -ForegroundColor Gray
    Write-Host "    - Admin account lacks Security Administrator role" -ForegroundColor Gray
    Write-Host "    - IdentityRiskyServicePrincipal.ReadWrite.All not consented" -ForegroundColor Gray
    Write-Host ""
    exit 1
}

# ── STEP 6: FIRE THE KILL SWITCH ─────────────────────────────────────────────
# This is the kill switch. Confirm-MgRiskyServicePrincipalCompromised
# flags the Service Principal as High Risk in Entra ID Protection.
# CAE then revokes the active token in near real-time.
#
# In production, this action would be triggered by:
#   - Automated detection from Entra ID Protection (anomalous sign-in)
#   - A SOC analyst responding to an alert
#   - An automated response playbook
#
# For this PoC, we inject it manually to prove the revocation mechanism
# independently of the detection layer.

Write-Host "  [*] Firing kill switch..." -ForegroundColor Red
Write-Host "      Flagging Service Principal as Compromised in Entra ID Protection" -ForegroundColor Gray
Write-Host "      Agent Object ID: $AgentObjectId" -ForegroundColor Gray
Write-Host ""

try {
    Confirm-MgRiskyServicePrincipalCompromised `
        -ServicePrincipalIds $AgentObjectId `
        -ErrorAction Stop

    Write-Host "  [+] Kill switch fired: Agent Risk set to HIGH." -ForegroundColor Red
    Write-Host "      Service Principal is now flagged as confirmedCompromised." -ForegroundColor Gray
    Write-Host ""

    # Store for Script 4
    $global:AgentObjectId = $AgentObjectId

} catch {
    Write-Host ""
    Write-Host "  [!] KILL SWITCH FAILED" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Common causes:" -ForegroundColor Yellow
    Write-Host "    - AgentObjectId is incorrect (verify it is the SP Object ID)" -ForegroundColor Gray
    Write-Host "    - Workload Identities Premium not provisioned" -ForegroundColor Gray
    Write-Host "    - Service Principal not in scope for ID Protection" -ForegroundColor Gray
    Write-Host "      (Managed Identities are out of scope — use App Registration)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# ── STEP 7: CAE PROPAGATION WAIT ─────────────────────────────────────────────
# CAE is near real-time but there is a brief propagation window between
# the risk signal being set and Graph API enforcement catching up.
# In GA configurations: typically 5-15 seconds
# In Preview (Q1 2026): up to 90 seconds in some tenant configurations
# We wait $PropagationWaitSeconds then test, retrying up to $MaxRetries times.

Write-Host "  [*] Waiting $PropagationWaitSeconds seconds for CAE signal propagation..." -ForegroundColor Yellow
Write-Host "      (GA: under 60s | Preview: up to 90s)" -ForegroundColor Gray

# Visual countdown
for ($i = $PropagationWaitSeconds; $i -gt 0; $i--) {
    Write-Host "      $i seconds remaining...   " -NoNewline -ForegroundColor DarkGray
    Start-Sleep -Seconds 1
    Write-Host "`r" -NoNewline
}

Write-Host ""
Write-Host "  [*] Testing token validity now..." -ForegroundColor Cyan
Write-Host ""

# ── STEP 8: TEST TOKEN VALIDITY — WITH RETRY LOOP ────────────────────────────
# Attempt to use the SAME token obtained in Script 1.
# If CAE has fired, this call returns 401 Unauthorized.
# If the token is still valid, we retry up to $MaxRetries times.

$TokenRevoked = $false
$AttemptNumber = 1

do {
    try {
        $Response = Invoke-RestMethod `
            -Method Get `
            -Uri "https://graph.microsoft.com/v1.0/organization" `
            -Headers $global:Headers `
            -ErrorAction Stop

        # Token still valid — CAE has not propagated yet
        if ($AttemptNumber -lt $MaxRetries) {
            Write-Host "  [~] Attempt $AttemptNumber of $MaxRetries — Token still valid." -ForegroundColor Yellow
            Write-Host "      CAE signal may still be propagating." -ForegroundColor Gray
            Write-Host "      Waiting $RetryWaitSeconds seconds before retry..." -ForegroundColor Gray
            Start-Sleep -Seconds $RetryWaitSeconds
            $AttemptNumber++
        } else {
            # Max retries exceeded — configuration gap
            Write-Host ""
            Write-Host "  [!] WARNING: TOKEN STILL VALID AFTER $MaxRetries ATTEMPTS" -ForegroundColor Yellow
            Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Yellow
            Write-Host "  CAE did not revoke the token within the expected window." -ForegroundColor Yellow
            Write-Host "  Total wait time: approximately $($PropagationWaitSeconds + ($RetryWaitSeconds * ($MaxRetries - 1))) seconds" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  This indicates a configuration gap. Common causes:" -ForegroundColor White
            Write-Host "    - Workload Identities Premium not fully provisioned" -ForegroundColor Gray
            Write-Host "    - CAE not enabled for this Service Principal" -ForegroundColor Gray
            Write-Host "    - Service Principal not a CAE-capable client" -ForegroundColor Gray
            Write-Host "    - Graph API not configured as CAE resource provider" -ForegroundColor Gray
            Write-Host "    - CA policy not targeting this Service Principal" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  Claim #3 NOT verified. Resolve configuration and retry." -ForegroundColor Red
            Write-Host ""
            Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
            Write-Host ""

            # Still reset the risk state before exiting
            Write-Host "  [*] Resetting Service Principal risk state before exit..." -ForegroundColor Cyan
            try {
                Invoke-MgDismissRiskyServicePrincipal `
                    -ServicePrincipalIds $AgentObjectId `
                    -ErrorAction Stop
                Write-Host "  [+] Risk state reset. Service Principal no longer flagged." -ForegroundColor Green
            } catch {
                Write-Host "  [!] Could not reset risk state automatically." -ForegroundColor Yellow
                Write-Host "      Reset manually in Entra ID Protection > Risky workload identities" -ForegroundColor Gray
            }
            Write-Host ""
            exit 1
        }

    } catch {
        $StatusCode = $_.Exception.Response.StatusCode.value__

        if ($StatusCode -eq 401) {
            $TokenRevoked = $true

            Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
            Write-Host "   SCRIPT 3 RESULT — KILL SWITCH CONFIRMED" -ForegroundColor Green
            Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
            Write-Host ""
            Write-Host "  [+] SUCCESS: Token revoked via CAE. The loop is terminated." -ForegroundColor Green
            Write-Host "  HTTP Status : 401 Unauthorized (INTENDED RESULT)" -ForegroundColor Green
            Write-Host "  Attempt     : $AttemptNumber of $MaxRetries" -ForegroundColor Gray
            Write-Host "  Error Detail: $($_.Exception.Message)" -ForegroundColor Gray
            Write-Host ""
            Write-Host "  The agent cannot proceed." -ForegroundColor White
            Write-Host "  Zero Trust killed the limbs." -ForegroundColor White
            Write-Host ""
            Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
            Write-Host "  Claim #3 verified: CAE revoked the active agent token in" -ForegroundColor White
            Write-Host "  near real-time on a risk signal, without physical access" -ForegroundColor White
            Write-Host "  to the compute node." -ForegroundColor White
            Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
            Write-Host ""

        } else {
            Write-Host "  [!] Unexpected error on attempt $AttemptNumber — HTTP $StatusCode" -ForegroundColor Red
            Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
            Write-Host ""
            Write-Host "  If HTTP 401 due to location block: Disable Script 2 CA policy and retry." -ForegroundColor Yellow
            Write-Host ""
            exit 1
        }
    }

} while (-not $TokenRevoked -and $AttemptNumber -le $MaxRetries)

# ── STEP 9: SESSION STATE — STORE FOR SCRIPT 4 ───────────────────────────────
# AgentObjectId is needed by Script 4 for the post-mortem audit.
# It is already stored in $global:AgentObjectId from Step 6.

Write-Host "  [*] Agent Object ID stored for Script 4 post-mortem audit." -ForegroundColor Cyan
Write-Host "      \$global:AgentObjectId = $global:AgentObjectId" -ForegroundColor Gray
Write-Host ""

# ── STEP 10: LAB RESET INSTRUCTIONS ──────────────────────────────────────────
# The Service Principal remains flagged as High Risk after this script.
# Script 4 (Post-Mortem Audit) needs it in this state to capture the record.
# After running Script 4, reset the risk state using the command below.

Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host "   LAB RESET — AFTER SCRIPT 4 IS COMPLETE" -ForegroundColor Yellow
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host ""
Write-Host "  DO NOT reset the risk state yet." -ForegroundColor White
Write-Host "  Script 4 needs the Service Principal in High Risk state" -ForegroundColor White
Write-Host "  to capture the post-mortem audit record." -ForegroundColor White
Write-Host ""
Write-Host "  After Script 4 completes, reset with:" -ForegroundColor White
Write-Host ""
Write-Host "  Invoke-MgDismissRiskyServicePrincipal ``" -ForegroundColor Cyan
Write-Host "    -ServicePrincipalIds '$AgentObjectId'" -ForegroundColor Cyan
Write-Host ""
Write-Host "  In production, this cmdlet would be used after a confirmed" -ForegroundColor Gray
Write-Host "  false positive or a completed incident response cycle —" -ForegroundColor Gray
Write-Host "  not as a routine reset." -ForegroundColor Gray
Write-Host ""

# ── STEP 11: NEXT STEPS ───────────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   SCRIPT 3 COMPLETE — CLAIM #3 VERIFIED" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Scorecard so far:" -ForegroundColor White
Write-Host "    [+] Claim #1: Agent authenticates via OAuth credentials    VERIFIED" -ForegroundColor Green
Write-Host "    [+] Claim #2: CA policy blocks agent at identity layer      VERIFIED" -ForegroundColor Green
Write-Host "    [+] Claim #3: CAE revokes active token in near real-time    VERIFIED" -ForegroundColor Green
Write-Host "    [ ] Claim #4: Audit trail documents the kill                PENDING" -ForegroundColor Gray
Write-Host ""
Write-Host "  ⚠  WAIT AT LEAST 3 MINUTES BEFORE RUNNING SCRIPT 4." -ForegroundColor Yellow
Write-Host "     CAE token revocation is near real-time (~15-90 seconds)." -ForegroundColor Gray
Write-Host "     BUT Entra Sign-in Logs for Service Principal events have" -ForegroundColor Gray
Write-Host "     a known ingestion latency of 2-5 minutes." -ForegroundColor Gray
Write-Host "     Running Script 4 immediately will return an empty log." -ForegroundColor Gray
Write-Host "     Wait 3 minutes — then run Script 4." -ForegroundColor White
Write-Host ""
Write-Host "  Next: After waiting, run Script 4 for the post-mortem audit." -ForegroundColor White
Write-Host "  Then reset the Service Principal risk state." -ForegroundColor White
Write-Host ""
Write-Host "  Full lab guide: medium.com/@albertjee" -ForegroundColor Cyan
Write-Host "  GitHub repo:    github.com/albertjee/entra-agent-identity-poc" -ForegroundColor Cyan
Write-Host ""
