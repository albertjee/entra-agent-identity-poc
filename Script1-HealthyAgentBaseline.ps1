# =============================================================================
# Script1-HealthyAgentBaseline.ps1
# Entra Agent Identity PoC — Script 1 of 4: Healthy Agent Baseline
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
#   This script establishes the baseline state for the PoC lab. It proves
#   that your test AI agent — represented by a Service Principal — can
#   authenticate successfully against Microsoft Entra ID using the OAuth 2.0
#   Client Credentials flow and make a live Microsoft Graph API call.
#
#   This is Claim #1 of the four-claim scorecard:
#   "A real AI agent can authenticate and operate under application
#    permissions via OAuth 2.0 client credentials in your tenant."
#
#   CRITICAL: Save $AccessToken and $Headers after running this script.
#   Script 3 (Kill Switch) reuses the SAME live token to prove that CAE
#   revokes that specific active token — not a freshly issued one.
#   Do not close your PowerShell session between Script 1 and Script 3.
#
# WHAT THIS SCRIPT DOES:
#   1. Loads the shared disclaimer module and verifies acknowledgment
#   2. Connects to Microsoft Graph (admin session for context verification)
#   3. Requests an OAuth 2.0 access token for the test Service Principal
#      using the Client Credentials flow (no user interaction required)
#   4. Makes a baseline Graph API call to /v1.0/organization
#   5. Confirms the agent is authenticated and operational
#   6. Stores the access token and headers in memory for Script 3
#
# PREREQUISITES:
#   - Microsoft Entra ID P2 license
#   - Workload Identities Premium license (for Scripts 3 and 4)
#   - A registered test App Registration (Service Principal)
#     with Organization.Read.All granted via Admin Consent
#   - Microsoft.Graph PowerShell module (v2.x — v1.0 surface, NO beta required)
#     Note: Beta module is only required for Script 4 Part A (sign-in log retrieval)
#
# GRAPH SCOPES USED (READ-ONLY):
#   - Organization.Read.All (granted to the test Service Principal)
#
# INSTALL MODULES IF NEEDED:
#   Install-Module Microsoft.Graph -Scope CurrentUser -Force
#   (Beta profile NOT required for this script)
#
# USAGE:
#   .\Script1-HealthyAgentBaseline.ps1
#
# EXPECTED OUTPUT:
#   Token acquired successfully. Agent is authorized.
#   Baseline established: Agent called Graph API successfully.
#   Tenant display name: [Your Test Tenant Name]
#   Access token and headers stored. Ready for Script 3.
#
# =============================================================================

#Requires -Version 5.1

# ── STEP 0: LOAD SHARED DISCLAIMER ───────────────────────────────────────────
# Dot-source the shared disclaimer module from the same directory as this script.
# On first run, the user must type "I AGREE" to proceed.
# On subsequent runs on the same machine, a brief reminder is shown only.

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
Show-PoCDisclaimer -ScriptName "Script 1 — Healthy Agent Baseline"

# ── STEP 1: CONFIGURATION ─────────────────────────────────────────────────────
# Replace these values with your test tenant and Service Principal details.
# NEVER use your production tenant ID, Client ID, or Client Secret here.
# These values should come from your dedicated PoC test tenant ONLY.

$TenantId     = "your-test-tenant-id"           # Entra tenant ID (GUID)
$ClientId     = "your-agent-client-id"          # App Registration Client ID
$ClientSecret = "your-agent-client-secret"      # App Registration Client Secret

# Validate configuration — catch unconfigured placeholders before running
if ($TenantId -eq "your-test-tenant-id" -or
    $ClientId -eq "your-agent-client-id" -or
    $ClientSecret -eq "your-agent-client-secret") {

    Write-Host ""
    Write-Host "  CONFIGURATION REQUIRED" -ForegroundColor Yellow
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Yellow
    Write-Host "  Replace the placeholder values in the CONFIGURATION section" -ForegroundColor White
    Write-Host "  of this script with your test tenant details:" -ForegroundColor White
    Write-Host ""
    Write-Host "    TenantId     — Your Entra test tenant ID (GUID)" -ForegroundColor Gray
    Write-Host "    ClientId     — Your test App Registration Client ID" -ForegroundColor Gray
    Write-Host "    ClientSecret — Your test App Registration Client Secret" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  See the Lab Prerequisites section in the companion article:" -ForegroundColor Gray
    Write-Host "  medium.com/@albertjee" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# ── STEP 2: PRE-FLIGHT CHECK ──────────────────────────────────────────────────
# Clear any variables left over from a previous run to ensure a clean state.
# This prevents stale tokens or headers from interfering with the baseline.

Write-Host "  [*] Running pre-flight checks..." -ForegroundColor Cyan

Clear-Variable -Name AccessToken, Headers, TokenResponse, Response `
    -ErrorAction SilentlyContinue

# Verify Microsoft Graph module is available (Beta only required for Script 4 Part A)
# Risky service principal cmdlets used in Scripts 3 and 4 are available in v1.0.
# Beta profile is NOT required for this script.
try {
    $MgContext = Get-MgContext -ErrorAction SilentlyContinue
    Write-Host "  [+] Microsoft Graph module: Available" -ForegroundColor Green
} catch {
    Write-Host "  [!] Microsoft Graph module not found." -ForegroundColor Red
    Write-Host "      Run: Install-Module Microsoft.Graph -Scope CurrentUser" -ForegroundColor Gray
    exit 1
}

Write-Host "  [+] Pre-flight complete." -ForegroundColor Green
Write-Host ""

# ── STEP 3: REQUEST OAUTH 2.0 TOKEN ──────────────────────────────────────────
# This is the Client Credentials flow — the same authentication mechanism
# used by AI agents, automation pipelines, and service accounts to obtain
# an access token without user interaction.
#
# This is what "the agent authenticating" looks like at the protocol level.
# There is no login prompt, no MFA challenge, no user present.
# The token is issued based solely on the Client ID and Client Secret.
# This is why ungoverned service principals are high-risk.

Write-Host "  [*] Requesting OAuth 2.0 token (Client Credentials flow) with CAE capability..." -ForegroundColor Cyan

# IMPORTANT: The claims parameter requests xms_cc=cp1 — this declares this client
# as CAE-capable. Without it, Microsoft Graph will not return a claims challenge
# when the token is revoked, and Scripts 2 and 3 cannot prove CAE correctly.
# Reference: https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation-workload

$CaeClaimsJson = '{"access_token":{"xms_cc":{"values":["cp1"]}}}'

$TokenBody = @{
    client_id     = $ClientId
    client_secret = $ClientSecret
    scope         = "https://graph.microsoft.com/.default"
    grant_type    = "client_credentials"
    claims        = $CaeClaimsJson
}

try {
    $TokenResponse = Invoke-RestMethod `
        -Method Post `
        -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
        -ContentType "application/x-www-form-urlencoded" `
        -Body $TokenBody `
        -ErrorAction Stop

    # Store token and headers — reused by Script 3
    $global:AccessToken = $TokenResponse.access_token
    $global:Headers     = @{ Authorization = "Bearer $global:AccessToken" }

    # Calculate token expiry before clearing TokenResponse
    $ExpiresInMinutes = [math]::Round($TokenResponse.expires_in / 60, 1)
    $TokenType  = $TokenResponse.token_type
    $TokenScope = $TokenResponse.scope

    # Secret hygiene — nullify sensitive variables immediately after use
    # ClientSecret and TokenResponse are no longer needed once token is stored
    $ClientSecret  = $null
    $TokenResponse = $null
    Write-Host "  [+] ClientSecret cleared from memory after token acquisition." -ForegroundColor Gray
    Write-Host "  [!] Note: \$global:AccessToken remains in session memory for Script 3." -ForegroundColor Gray
    Write-Host "      Do not run other untrusted scripts in this session." -ForegroundColor Gray
    Write-Host ""

    Write-Host "  [+] Token acquired successfully. Agent is authorized." -ForegroundColor Green
    Write-Host "      Token type:   $TokenType" -ForegroundColor Gray
    Write-Host "      Expires in:   $ExpiresInMinutes minutes" -ForegroundColor Gray
    Write-Host "      Scope:        $TokenScope" -ForegroundColor Gray
    Write-Host ""

} catch {
    Write-Host ""
    Write-Host "  [!] TOKEN REQUEST FAILED" -ForegroundColor Red
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Common causes:" -ForegroundColor Yellow
    Write-Host "    - Client Secret has expired (generate a new one in App Registration)" -ForegroundColor Gray
    Write-Host "    - Incorrect TenantId, ClientId, or ClientSecret values" -ForegroundColor Gray
    Write-Host "    - Service Principal has been disabled in Entra ID" -ForegroundColor Gray
    Write-Host "    - Organization.Read.All not granted via Admin Consent" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# ── STEP 4: BASELINE GRAPH API CALL ──────────────────────────────────────────
# Make a live call to the Microsoft Graph API using the agent's access token.
# This proves the token is valid and the agent has the permissions it claims.
#
# Target: /v1.0/organization
# Returns basic tenant information — non-sensitive, read-only.
# Requires Organization.Read.All granted via Admin Consent to the Service Principal.

Write-Host "  [*] Making baseline Graph API call to /v1.0/organization..." -ForegroundColor Cyan

try {
    $Response = Invoke-RestMethod `
        -Method Get `
        -Uri "https://graph.microsoft.com/v1.0/organization" `
        -Headers $global:Headers `
        -ErrorAction Stop

    $TenantDisplayName = $Response.value[0].displayName
    $TenantDomain      = $Response.value[0].verifiedDomains |
                         Where-Object { $_.isDefault } |
                         Select-Object -ExpandProperty name -First 1

    Write-Host "  [+] Baseline established: Agent called Graph API successfully." -ForegroundColor Green
    Write-Host ""
    Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
    Write-Host "   BASELINE RESULTS" -ForegroundColor Green
    Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
    Write-Host "   Tenant display name : $TenantDisplayName" -ForegroundColor White
    Write-Host "   Default domain      : $TenantDomain" -ForegroundColor White
    Write-Host "   API response status : 200 OK" -ForegroundColor White
    Write-Host "   Agent status        : AUTHENTICATED AND OPERATIONAL" -ForegroundColor Green
    Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
    Write-Host ""

} catch {
    $StatusCode = $_.Exception.Response.StatusCode.value__

    Write-Host ""
    Write-Host "  [!] GRAPH API CALL FAILED" -ForegroundColor Red
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
    Write-Host "  HTTP Status: $StatusCode" -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ""

    if ($StatusCode -eq 401) {
        Write-Host "  401 Unauthorized — possible causes:" -ForegroundColor Yellow
        Write-Host "    - Organization.Read.All not granted via Admin Consent" -ForegroundColor Gray
        Write-Host "    - Token acquired for wrong tenant" -ForegroundColor Gray
        Write-Host "    - Conditional Access policy blocking the Service Principal" -ForegroundColor Gray
    } elseif ($StatusCode -eq 403) {
        Write-Host "  403 Forbidden — Admin Consent not granted for Organization.Read.All" -ForegroundColor Yellow
        Write-Host "    In Entra Admin Center: App Registrations > Your App > API Permissions" -ForegroundColor Gray
        Write-Host "    Click 'Grant admin consent for [tenant]'" -ForegroundColor Gray
    }

    Write-Host ""
    Write-Host "  See troubleshooting table in companion article: medium.com/@albertjee" -ForegroundColor Cyan
    Write-Host ""
    exit 1
}

# ── STEP 5: SESSION STATE CONFIRMATION ───────────────────────────────────────
# Confirm that the access token and headers are stored in the global scope
# and available for Script 3. This is critical — Script 3 must reuse this
# exact token to prove CAE revokes an ACTIVE token, not a new one.

Write-Host "  [*] Verifying session state for Script 3..." -ForegroundColor Cyan

if ($global:AccessToken -and $global:Headers) {
    Write-Host "  [+] Access token stored in global scope. (\$global:AccessToken)" -ForegroundColor Green
    Write-Host "  [+] Authorization headers stored. (\$global:Headers)" -ForegroundColor Green
    Write-Host ""
    Write-Host "  ⚠  DO NOT CLOSE THIS POWERSHELL SESSION." -ForegroundColor Yellow
    Write-Host "     Script 3 (Kill Switch) must run in this same session" -ForegroundColor Yellow
    Write-Host "     to reuse the active token and prove CAE revocation." -ForegroundColor Yellow
    Write-Host ""
} else {
    Write-Host "  [!] Warning: Token or headers not stored correctly." -ForegroundColor Red
    Write-Host "      Script 3 may not function as expected." -ForegroundColor Red
    Write-Host ""
}

# ── STEP 6: NEXT STEPS ───────────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   SCRIPT 1 COMPLETE — CLAIM #1 VERIFIED" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Claim verified: A real AI agent can authenticate and operate" -ForegroundColor White
Write-Host "  under application permissions via OAuth 2.0 client credentials." -ForegroundColor White
Write-Host ""
Write-Host "  Next steps:" -ForegroundColor White
Write-Host "    Script 2 — Instruction Drift Block (CA Location Policy)" -ForegroundColor Gray
Write-Host "    Script 3 — Loop-and-Burn Kill Switch (CAE + Risk Signal)" -ForegroundColor Gray
Write-Host "    Script 4 — Post-Mortem Audit (Sign-in Log + Risk Record)" -ForegroundColor Gray
Write-Host ""
Write-Host "  Full lab guide: medium.com/@albertjee" -ForegroundColor Cyan
Write-Host "  GitHub repo:    github.com/albertjee/entra-agent-identity-poc" -ForegroundColor Cyan
Write-Host ""
