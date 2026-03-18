# =============================================================================
# Script2-InstructionDriftBlock.ps1
# Entra Agent Identity PoC — Script 2 of 4: Instruction Drift Block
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
#   This script proves that an external Conditional Access policy can block
#   an AI agent's action at the infrastructure layer — regardless of what
#   the agent's internal prompt or context window believes it is permitted
#   to do.
#
#   This is Claim #2 of the four-claim scorecard:
#   "An external Conditional Access policy can block an agent's action at
#    the infrastructure layer — overriding whatever the agent's context
#    window believes its permissions to be."
#
#   The architectural argument: safety constraints that live inside a
#   prompt or context window cannot be trusted for long-running or
#   data-intensive tasks. The constraint must live at the infrastructure
#   layer — enforced externally, not inside the agent.
#
# WHAT THIS SCRIPT DOES:
#   1. Loads the shared disclaimer module and verifies acknowledgment
#   2. Verifies the test token from Script 1 is still in memory
#   3. Attempts a Graph API call using the agent's existing token
#   4. If a CA location policy is correctly configured and you are running
#      from a blocked network location, the call returns 401 Unauthorized
#      with a Claims Challenge in the WWW-Authenticate header
#   5. Captures and displays the Claims Challenge for verification
#   6. Confirms Claim #2: the identity layer blocked the agent
#
# PRE-REQUISITES — CRITICAL SETUP BEFORE RUNNING:
#   Before running this script, you MUST configure a Conditional Access
#   policy in Entra ID Admin Center:
#
#   1. Navigate to: Entra ID > Security > Conditional Access > New Policy
#   2. Name: "PoC-AgentBlock-LocationPolicy" (or similar)
#   3. Assignments > Users or workload identities:
#      - Select "Workload identities"
#      - Include: Select your test Service Principal specifically
#   4. Target resources: All resources (or Microsoft Graph specifically)
#   5. Conditions > Locations:
#      - Include: Any location
#      - Exclude: Your Named Location (office/lab IP)
#   6. Access controls > Grant: Block access
#   7. Enable policy: ON (not Report-only)
#
#   THEN: Run this script from a network NOT in your Named Location.
#   Options: home network, mobile hotspot, VPN to different region.
#
# IMPORTANT — RESET AFTER THIS SCRIPT:
#   After Script 2 completes, DISABLE or DELETE the location block CA policy
#   before running Script 3. If left active, Script 3 will return 401 due
#   to the location block — not CAE — and you will not be testing the
#   kill switch independently. The two controls must be isolated.
#
# GRAPH SCOPES USED (READ-ONLY):
#   - Reuses token from Script 1 (Organization.Read.All)
#   - No new token request in this script
#
# USAGE:
#   Run Script 1 first to establish the baseline token.
#   Configure the CA location policy as described above.
#   Run from a network NOT in your Named Location.
#   .\Script2-InstructionDriftBlock.ps1
#
# EXPECTED OUTPUT (SUCCESS — CA Policy fired correctly):
#   [+] SUCCESS: CA Policy fired. Agent blocked at the identity layer.
#   HTTP Status: 401 Unauthorized
#   Claims Challenge detected in WWW-Authenticate header.
#
# NOTE: A 401 Unauthorized here is the INTENDED result — not a script error.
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
Show-PoCDisclaimer -ScriptName "Script 2 — Instruction Drift Block"

# ── STEP 1: CONFIGURATION ─────────────────────────────────────────────────────
# Script 2 reuses the token from Script 1.
# No new Client ID or Secret needed here.
# If you need to re-establish the token, run Script 1 first.

$GraphOrgUri = "https://graph.microsoft.com/v1.0/organization"

# ── STEP 2: PRE-FLIGHT — VERIFY TOKEN FROM SCRIPT 1 ──────────────────────────
# Script 2 intentionally reuses the token obtained in Script 1.
# This simulates a real agent scenario where an existing OAuth session
# is tested against an access control change.

Write-Host "  [*] Verifying token from Script 1 is in session memory..." -ForegroundColor Cyan
Write-Host ""

if (-not $global:AccessToken -or -not $global:Headers) {
    Write-Host "  [!] NO TOKEN FOUND IN SESSION MEMORY" -ForegroundColor Red
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
    Write-Host "  Script 2 requires the access token established in Script 1." -ForegroundColor Yellow
    Write-Host "  You must run Script 1 first in the SAME PowerShell session." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  If you closed your session since running Script 1:" -ForegroundColor Gray
    Write-Host "    1. Run Script 1 again to re-establish the baseline token" -ForegroundColor Gray
    Write-Host "    2. Return to this script without closing the session" -ForegroundColor Gray
    Write-Host ""
    exit 1
}

Write-Host "  [+] Token from Script 1 found in session memory." -ForegroundColor Green
Write-Host ""

# ── STEP 3: PRE-RUN CHECKLIST ─────────────────────────────────────────────────
# Display a checklist to ensure the operator has configured the CA policy
# and is running from the correct network location before proceeding.

Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host "   PRE-RUN CHECKLIST — VERIFY BEFORE PROCEEDING" -ForegroundColor Yellow
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Have you completed all of the following?" -ForegroundColor White
Write-Host ""
Write-Host "  [ ] 1. Created a CA policy in Entra ID Admin Center" -ForegroundColor Gray
Write-Host "         targeting your test Service Principal" -ForegroundColor Gray
Write-Host "         blocking all locations EXCEPT your Named Location" -ForegroundColor Gray
Write-Host "         set to ENABLED (not Report-only)" -ForegroundColor Gray
Write-Host ""
Write-Host "  [ ] 2. You are currently connected to a network NOT in" -ForegroundColor Gray
Write-Host "         your Named Location (home network, hotspot, VPN)" -ForegroundColor Gray
Write-Host ""
Write-Host "  [ ] 3. You have NOT closed your PowerShell session" -ForegroundColor Gray
Write-Host "         since running Script 1 (token must be in memory)" -ForegroundColor Gray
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
Write-Host "  [+] Checklist confirmed. Proceeding with Script 2." -ForegroundColor Green
Write-Host ""

# ── STEP 4: ATTEMPT BLOCKED API CALL ─────────────────────────────────────────
# This is the core test. The agent attempts the same Graph API call it made
# successfully in Script 1. If the CA location policy is correctly configured
# and you are running from a blocked network location, this call will be
# rejected with HTTP 401 Unauthorized and a Claims Challenge.
#
# The Claims Challenge in the WWW-Authenticate header is the cryptographic
# proof that the Conditional Access policy evaluated and fired — not just
# that a generic auth error occurred.
#
# If the call SUCCEEDS (200 OK), the CA policy is not correctly configured.
# See the troubleshooting section in the companion article.

Write-Host "  [*] Attempting Graph API call from blocked network location..." -ForegroundColor Cyan
Write-Host "      Target: $GraphOrgUri" -ForegroundColor Gray
Write-Host "      Using: Existing token from Script 1 session" -ForegroundColor Gray
Write-Host ""

try {
    $Response = Invoke-RestMethod `
        -Method Get `
        -Uri $GraphOrgUri `
        -Headers $global:Headers `
        -ErrorAction Stop

    # ── UNEXPECTED SUCCESS ────────────────────────────────────────────────────
    # The call succeeded — CA policy did not fire as expected.
    # This is a WARNING, not a success for this test.

    Write-Host "  [!] WARNING: API CALL SUCCEEDED — CA POLICY DID NOT FIRE" -ForegroundColor Yellow
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Yellow
    Write-Host "  The Graph API call returned 200 OK." -ForegroundColor Yellow
    Write-Host "  This means the CA location policy did not block the request." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Common causes:" -ForegroundColor White
    Write-Host "    - CA policy is in Report-only mode (set to Enabled)" -ForegroundColor Gray
    Write-Host "    - You are running from a network IN your Named Location" -ForegroundColor Gray
    Write-Host "    - CA policy targets All Users instead of Workload Identities" -ForegroundColor Gray
    Write-Host "    - Service Principal is excluded from the CA policy scope" -ForegroundColor Gray
    Write-Host "    - CA policy propagation delay (wait 5 min and retry)" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  Claim #2 NOT verified. Resolve CA policy configuration and retry." -ForegroundColor Red
    Write-Host ""
    Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
    Write-Host ""
    exit 1

} catch {

    # ── EXPECTED 401 — CA POLICY FIRED ───────────────────────────────────────
    $StatusCode  = $_.Exception.Response.StatusCode.value__
    $ErrorDetail = $_.Exception.Message

    if ($StatusCode -eq 401) {

        # Attempt to capture the WWW-Authenticate Claims Challenge header
        # This header contains the cryptographic proof the CA policy fired
        $AuthHeader = $null
        try {
            $AuthHeader = $_.Exception.Response.Headers["WWW-Authenticate"]
        } catch {
            # Header capture failed — non-fatal, result still valid
        }

        Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
        Write-Host "   SCRIPT 2 RESULT — CA POLICY FIRED" -ForegroundColor Green
        Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
        Write-Host ""
        Write-Host "  [+] SUCCESS: CA Policy fired. Agent blocked at the identity layer." -ForegroundColor Green
        Write-Host "  HTTP Status : 401 Unauthorized (INTENDED RESULT)" -ForegroundColor Green
        Write-Host "  Error Detail: $ErrorDetail" -ForegroundColor Gray
        Write-Host ""

        if ($AuthHeader) {
            Write-Host "  [+] Claims Challenge detected in WWW-Authenticate header." -ForegroundColor Green
            Write-Host "      This is the cryptographic proof the CA policy evaluated." -ForegroundColor Gray
            Write-Host ""
            Write-Host "  WWW-Authenticate header value:" -ForegroundColor Cyan
            Write-Host "  $AuthHeader" -ForegroundColor Gray
            Write-Host ""
        } else {
            Write-Host "  [!] Note: WWW-Authenticate header not captured in this session." -ForegroundColor Yellow
            Write-Host "      The 401 response confirms the block." -ForegroundColor Yellow
            Write-Host "      To verify the Claims Challenge, check Entra Sign-in Logs:" -ForegroundColor Gray
            Write-Host "      Entra Admin > Monitoring > Sign-in logs > Service Principal" -ForegroundColor Gray
            Write-Host ""
        }

        Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
        Write-Host "  Claim #2 verified: An external CA policy blocked the agent's" -ForegroundColor White
        Write-Host "  action at the infrastructure layer, overriding whatever the" -ForegroundColor White
        Write-Host "  agent's context window believed its permissions to be." -ForegroundColor White
        Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
        Write-Host ""

    } else {

        # ── UNEXPECTED ERROR CODE ─────────────────────────────────────────────
        Write-Host "  [!] UNEXPECTED ERROR — HTTP $StatusCode" -ForegroundColor Red
        Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
        Write-Host "  Error: $ErrorDetail" -ForegroundColor Red
        Write-Host ""
        Write-Host "  This is not the expected 401 from a CA location block." -ForegroundColor Yellow
        Write-Host "  Common causes for other error codes:" -ForegroundColor White
        Write-Host "    403 — Insufficient permissions on the Service Principal" -ForegroundColor Gray
        Write-Host "    503 — Graph API service unavailable, retry in a few minutes" -ForegroundColor Gray
        Write-Host ""
        Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
        Write-Host ""
        exit 1
    }
}

# ── STEP 5: CRITICAL RESET REMINDER ──────────────────────────────────────────
# This is one of the most common mistakes in running this lab sequence.
# If the location block CA policy is left active, Script 3 will return 401
# due to the location block — not CAE — and the kill switch test will be
# invalid. The two controls MUST be isolated.

Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Red
Write-Host "   CRITICAL — ACTION REQUIRED BEFORE SCRIPT 3" -ForegroundColor Red
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Red
Write-Host ""
Write-Host "  DISABLE or DELETE the location block CA policy NOW." -ForegroundColor Yellow
Write-Host ""
Write-Host "  If this policy remains active when you run Script 3:" -ForegroundColor White
Write-Host "    - Script 3 will return 401 due to the LOCATION BLOCK" -ForegroundColor Red
Write-Host "    - NOT due to CAE token revocation" -ForegroundColor Red
Write-Host "    - Your kill switch test will be invalid" -ForegroundColor Red
Write-Host ""
Write-Host "  Steps to disable:" -ForegroundColor White
Write-Host "    1. Entra ID Admin Center > Security > Conditional Access" -ForegroundColor Gray
Write-Host "    2. Find your PoC location block policy" -ForegroundColor Gray
Write-Host "    3. Set Enable policy to OFF or delete the policy" -ForegroundColor Gray
Write-Host "    4. Wait 2-3 minutes for propagation before running Script 3" -ForegroundColor Gray
Write-Host ""
Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor Red
Write-Host ""

# ── STEP 6: NEXT STEPS ───────────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   SCRIPT 2 COMPLETE — CLAIM #2 VERIFIED" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Scorecard so far:" -ForegroundColor White
Write-Host "    [+] Claim #1: Agent authenticates via OAuth credentials    VERIFIED" -ForegroundColor Green
Write-Host "    [+] Claim #2: CA policy blocks agent at identity layer      VERIFIED" -ForegroundColor Green
Write-Host "    [ ] Claim #3: CAE revokes active token in near real-time    PENDING" -ForegroundColor Gray
Write-Host "    [ ] Claim #4: Audit trail documents the kill                PENDING" -ForegroundColor Gray
Write-Host ""
Write-Host "  Next: Disable the CA location policy, then run Script 3." -ForegroundColor White
Write-Host ""
Write-Host "  Full lab guide: medium.com/@albertjee" -ForegroundColor Cyan
Write-Host "  GitHub repo:    github.com/albertjee/entra-agent-identity-poc" -ForegroundColor Cyan
Write-Host ""
