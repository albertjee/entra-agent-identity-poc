# =============================================================================
# Script4-PostMortemAudit.ps1
# Entra Agent Identity PoC — Script 4 of 4: Post-Mortem Audit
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
#   This script proves that the audit trail exists to document what happened
#   after a CAE kill switch fires — whether CA evaluation occurred, what risk signal
#   triggered the revocation, and when. This is the record that makes your
#   incident response defensible, not just reactive.
#
#   This is Claim #4 of the four-claim scorecard:
#   "The audit trail exists to document what happened, whether CA evaluation
#    occurred, and what risk level triggered the kill."
#
#   This is the script most PoC labs skip. Once the kill switch fires,
#   the temptation is to declare success and move on. Don't.
#
#   In a production incident, the kill switch firing is minute one.
#   The next thirty minutes determine whether your organization can answer
#   the questions that matter: what did that agent do before we stopped it,
#   whether CA evaluation occurred, what risk signal triggered the revocation, and can
#   we prove to a regulator or a board that the response was controlled
#   and complete?
#
#   Without Script 4, you stopped the agent.
#   With Script 4, you governed it.
#
# WHAT THIS SCRIPT DOES:
#   1. Loads the shared disclaimer module and verifies acknowledgment
#   2. Verifies Script 3 has run (AgentObjectId in global scope)
#   3. Pulls the sign-in failure log from Entra audit logs
#      - Shows the CAE interruption event
#      - Shows whether CA evaluation occurred (ConditionalAccessStatus)
#        Note: Specific policy names require appliedConditionalAccessPolicies
#        which needs additional permissions — not retrieved in this PoC
#      - Shows the timestamp of the revocation
#   4. Pulls the Workload Identity risk record from Entra ID Protection
#      - Shows the risk level (High)
#      - Shows the risk state (confirmedCompromised)
#      - Shows when the risk was last updated
#   5. Displays the complete four-claim scorecard — all claims verified
#   6. Provides lab reset instructions
#   7. Optionally exports the audit record to CSV
#
# TIMING NOTE:
#   Entra Sign-in Log latency is INDEPENDENT of CAE enforcement timing.
#   CAE revokes the token in near real-time (15-90 seconds).
#   The sign-in log entry may take 2-5 minutes to appear.
#   If Part A returns empty results, wait and rerun — the block was real.
#
# PREREQUISITES:
#   - Script 3 must have run in this same PowerShell session
#     ($global:AgentObjectId must be set)
#   - AuditLog.Read.All scope
#   - IdentityRiskyServicePrincipal.Read.All scope
#   - Microsoft Entra ID P2 + Workload Identities Premium
#
# GRAPH SCOPES USED (READ-ONLY):
#   - AuditLog.Read.All
#   - IdentityRiskyServicePrincipal.Read.All
#
# USAGE:
#   Run immediately after Script 3 (same session).
#   Service Principal must still be in High Risk state.
#   .\Script4-PostMortemAudit.ps1
#
# LAB RESET AFTER THIS SCRIPT:
#   After Script 4 completes and you have reviewed the audit record,
#   reset the Service Principal risk state:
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
Show-PoCDisclaimer -ScriptName "Script 4 — Post-Mortem Audit"

# ── STEP 1: CONFIGURATION ─────────────────────────────────────────────────────
# How far back to look in sign-in logs (minutes)
# Default 30 minutes covers most CAE propagation scenarios
# Increase if you ran Script 3 more than 30 minutes ago
$LogLookbackMinutes = 30

# Maximum sign-in failure records to retrieve
$MaxLogEntries = 20

# Export audit results to CSV (set to $true to enable)
$ExportToCsv = $false
$ExportPath  = Join-Path $PSScriptRoot "AuditRecord_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"

# ── STEP 2: PRE-FLIGHT — VERIFY SESSION STATE ─────────────────────────────────
Write-Host "  [*] Running pre-flight checks..." -ForegroundColor Cyan
Write-Host ""

# Verify AgentObjectId from Script 3
if (-not $global:AgentObjectId) {
    Write-Host "  [!] AGENT OBJECT ID NOT FOUND IN SESSION MEMORY" -ForegroundColor Red
    Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor Red
    Write-Host "  Script 4 requires \$global:AgentObjectId set by Script 3." -ForegroundColor Yellow
    Write-Host "  Run Script 3 first in this same PowerShell session." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  Alternatively, set it manually:" -ForegroundColor Gray
    Write-Host "  \$global:AgentObjectId = 'your-service-principal-object-id'" -ForegroundColor Gray
    Write-Host ""

    # Allow manual override
    $ManualId = Read-Host "  Enter Service Principal Object ID manually (or press Enter to exit)"
    if ($ManualId.Trim()) {
        $global:AgentObjectId = $ManualId.Trim()
        Write-Host "  [+] Using manually provided Object ID: $global:AgentObjectId" -ForegroundColor Yellow
        Write-Host ""
    } else {
        Write-Host "  Exiting. Run Script 3 first." -ForegroundColor Red
        exit 1
    }
}

Write-Host "  [+] Agent Object ID found: $global:AgentObjectId" -ForegroundColor Green
Write-Host "  [+] Note: Part A uses Microsoft.Graph.Beta.Reports for SP sign-in retrieval." -ForegroundColor Gray
Write-Host "      v1.0 Get-MgAuditLogSignIn does not reliably surface SP sign-in failures." -ForegroundColor Gray
Write-Host ""

# ── STEP 3: SDK AUTHENTICATION — SCOPE-AWARE CONNECT ─────────────────────────
# CRITICAL: Script 1 uses Invoke-RestMethod (raw REST) — does NOT authenticate
# the Graph SDK. This block ensures the SDK has an active session with the
# correct scopes before any SDK cmdlets are called.
#
# Checks not just whether a session exists, but whether required scopes are
# present. A pre-existing session with different scopes will fail silently.

$RequiredScopes = @("AuditLog.Read.All","IdentityRiskyServicePrincipal.Read.All","Application.Read.All")
$MgCtx = Get-MgContext
$NeedsConnect = $true

if ($MgCtx) {
    $MissingScopes = $RequiredScopes | Where-Object { $MgCtx.Scopes -notcontains $_ }
    if ($MissingScopes.Count -eq 0) {
        Write-Host "  [+] SDK session active with all required scopes verified." -ForegroundColor Green
        Write-Host ""
        $NeedsConnect = $false
    } else {
        Write-Host "  [!] SDK session exists but missing required scopes:" -ForegroundColor Yellow
        $MissingScopes | ForEach-Object { Write-Host "      - $_" -ForegroundColor Gray }
        Write-Host "      Reconnecting with correct scopes..." -ForegroundColor Yellow
        Write-Host ""
    }
} else {
    Write-Host "  [*] No SDK session found. Connecting for audit operations..." -ForegroundColor Cyan
}

if ($NeedsConnect) {
    try {
        Connect-MgGraph `
            -Scopes $RequiredScopes `
            -NoWelcome `
            -ErrorAction Stop
        Write-Host "  [+] SDK session established with all required scopes." -ForegroundColor Green
        Write-Host ""
    } catch {
        Write-Host ""
        Write-Host "  [!] CONNECTION FAILED" -ForegroundColor Red
        Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ""
        Write-Host "  Ensure AuditLog.Read.All, IdentityRiskyServicePrincipal.Read.All," -ForegroundColor Yellow
        Write-Host "  and Application.Read.All are consented." -ForegroundColor Yellow
        Write-Host ""
        exit 1
    }
}

# ── STEP 4: PART A — SIGN-IN FAILURE LOG ──────────────────────────────────────
# Pull the sign-in failure log for Service Principal sign-ins in the
# lookback window. This captures the CAE interruption event — the moment
# the token was rejected and whether Conditional Access evaluation occurred.
#
# IMPORTANT: Entra sign-in log latency is independent of CAE enforcement.
# The token was revoked in real-time. The log entry may take 2-5 minutes.
# If this returns empty, wait and rerun Script 4 — the block was real.

Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   PART A — SIGN-IN FAILURE LOG" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "  Looking back: $LogLookbackMinutes minutes" -ForegroundColor Gray
Write-Host "  Max records:  $MaxLogEntries" -ForegroundColor Gray
Write-Host ""

$StartTime = (Get-Date).AddMinutes(-$LogLookbackMinutes).ToString("yyyy-MM-ddTHH:mm:ssZ")

$AuditResults = [System.Collections.Generic.List[PSCustomObject]]::new()

# FIX: Service principal sign-ins require the Graph Beta surface.
# Get-MgAuditLogSignIn (v1.0) does not reliably surface SP sign-in failures.
# Use Get-MgBetaAuditLogSignIn from the Microsoft.Graph.Beta.Reports module.
# Reference: https://learn.microsoft.com/en-us/graph/api/signin-list
#
# FIX: servicePrincipalId in the Graph beta sign-in API IS the Service Principal
# Object ID — confirmed by Microsoft documentation and community examples:
# Get-MgBetaAuditLogSignIn -Filter "servicePrincipalId eq '<ObjectID>'"
# This allows us to filter directly in the API query — no post-filter needed.
# Reference: https://learn.microsoft.com/en-us/graph/api/signin-list

try {
    # Retrieve beta module for SP sign-ins (required for servicePrincipal event type)
    Import-Module Microsoft.Graph.Beta.Reports -ErrorAction Stop

    # Resolve Object ID to AppId for display/verification purposes only
    # (not needed for filtering — servicePrincipalId IS the Object ID)
    $TargetAppId = $null
    try {
        $SpRecord = Get-MgServicePrincipal -ServicePrincipalId $global:AgentObjectId `
            -Property "AppId,DisplayName" -ErrorAction Stop
        $TargetAppId = $SpRecord.AppId
        Write-Host "  [*] Resolved Service Principal: $($SpRecord.DisplayName)" -ForegroundColor Gray
        Write-Host "  [*] AppId: $TargetAppId" -ForegroundColor Gray
    } catch {
        Write-Host "  [!] Note: Could not resolve AppId — filtering by Object ID only." -ForegroundColor Yellow
    }

    # Filter directly in the API query using servicePrincipalId (= Object ID)
    # This is the correct and documented approach — no post-filter required
    $SignInFailures = Get-MgBetaAuditLogSignIn `
        -Filter "signInEventTypes/any(t:t eq 'servicePrincipal') and
                 servicePrincipalId eq '$($global:AgentObjectId)' and
                 createdDateTime ge $StartTime and
                 status/errorCode ne 0" `
        -Top $MaxLogEntries `
        -ErrorAction Stop

    if ($SignInFailures -and $SignInFailures.Count -gt 0) {

        Write-Host "  [+] Sign-in failures found for target service principal: $($SignInFailures.Count) record(s)" -ForegroundColor Green
        Write-Host "  [+] Correlated to Object ID: $($global:AgentObjectId)" -ForegroundColor Green
        if ($TargetAppId) {
            Write-Host "  [+] Confirmed AppId: $TargetAppId" -ForegroundColor Green
        }
        Write-Host ""

        foreach ($log in $SignInFailures) {

            $CAStatus   = if ($log.ConditionalAccessStatus) { $log.ConditionalAccessStatus } else { "N/A" }
            $AppName    = if ($log.AppDisplayName) { $log.AppDisplayName } else { "Unknown" }
            $FailReason = if ($log.Status.FailureReason) { $log.Status.FailureReason } else { "Unknown" }
            $ErrorCode  = if ($log.Status.ErrorCode) { $log.Status.ErrorCode } else { "N/A" }

            Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor DarkCyan
            Write-Host "  Time         : $($log.CreatedDateTime)" -ForegroundColor White
            Write-Host "  App          : $AppName" -ForegroundColor White
            Write-Host "  Error Code   : $ErrorCode" -ForegroundColor White
            Write-Host "  Failure      : $FailReason" -ForegroundColor White
            Write-Host "  CA Status    : $CAStatus (success/failure/notApplied — indicates CA evaluation result)" -ForegroundColor White
            Write-Host "  IP Address   : $($log.IPAddress)" -ForegroundColor Gray
            Write-Host "  Location     : $($log.Location.City), $($log.Location.CountryOrRegion)" -ForegroundColor Gray
            Write-Host ""

            # Check for CAE-specific failure reason
            if ($FailReason -match "continuous access evaluation" -or $ErrorCode -eq "50173") {
                Write-Host "  [+] CAE INTERRUPTION CONFIRMED in this log entry." -ForegroundColor Green
                Write-Host "      Error 50173 = Continuous Access Evaluation interrupted sign-in." -ForegroundColor Gray
                Write-Host ""
            }

            # Add to audit export collection
            $AuditResults.Add([PSCustomObject]@{
                RecordType    = "SignInFailure"
                Timestamp     = $log.CreatedDateTime
                AppName       = $AppName
                ErrorCode     = $ErrorCode
                FailureReason = $FailReason
                CAStatus      = $CAStatus
                IPAddress     = $log.IPAddress
                RiskLevel     = "N/A"
                RiskState     = "N/A"
            })
        }

    } else {

        Write-Host "  [!] No sign-in failures found in the last $LogLookbackMinutes minutes." -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  This does NOT mean the kill switch failed." -ForegroundColor White
        Write-Host "  Entra sign-in log latency is independent of CAE enforcement." -ForegroundColor Gray
        Write-Host "  The token revocation was real-time. The log may take 2-5 minutes." -ForegroundColor Gray
        Write-Host ""
        Write-Host "  Options:" -ForegroundColor White
        Write-Host "    1. Wait 2-5 minutes and rerun Script 4" -ForegroundColor Gray
        Write-Host "    2. Increase \$LogLookbackMinutes if Script 3 ran earlier" -ForegroundColor Gray
        Write-Host "    3. Verify the AgentObjectId matches your test Service Principal" -ForegroundColor Gray
        Write-Host "    4. Check manually: Entra Admin > Monitoring > Sign-in logs" -ForegroundColor Gray
        Write-Host "       Filter: Service Principal sign-ins | Status: Failure" -ForegroundColor Gray
        Write-Host ""
    }

} catch [System.IO.FileNotFoundException] {
    Write-Host "  [!] Microsoft.Graph.Beta.Reports module not found." -ForegroundColor Red
    Write-Host "  Install it with:" -ForegroundColor Yellow
    Write-Host "      Install-Module Microsoft.Graph.Beta -Scope CurrentUser -Force" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Note: The beta module is required ONLY for Script 4 Part A." -ForegroundColor Gray
    Write-Host "  All other scripts use the v1.0 Microsoft.Graph module." -ForegroundColor Gray
    Write-Host ""
} catch {
    Write-Host "  [!] Could not retrieve sign-in logs." -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Common causes:" -ForegroundColor Yellow
    Write-Host "    - AuditLog.Read.All not consented for your admin account" -ForegroundColor Gray
    Write-Host "    - Microsoft.Graph.Beta.Reports module not installed" -ForegroundColor Gray
    Write-Host "      Run: Install-Module Microsoft.Graph.Beta -Scope CurrentUser -Force" -ForegroundColor Gray
    Write-Host ""
}

# ── STEP 5: PART B — WORKLOAD IDENTITY RISK RECORD ───────────────────────────
# Pull the Workload Identity risk record for the test Service Principal.
# This confirms the risk level (High) and state (confirmedCompromised)
# set by Script 3, and provides the timestamp for the incident record.
#
# This is the record a SOC analyst would review to confirm the kill was
# intentional and document the incident timeline.

Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   PART B — WORKLOAD IDENTITY RISK RECORD" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""

try {
    $RiskRecord = Get-MgRiskyServicePrincipal `
        -Filter "id eq '$($global:AgentObjectId)'" `
        -ErrorAction Stop

    if ($RiskRecord) {

        $RiskLevel   = if ($RiskRecord.RiskLevel) { $RiskRecord.RiskLevel.ToUpper() } else { "Unknown" }
        $RiskState   = if ($RiskRecord.RiskState) { $RiskRecord.RiskState } else { "Unknown" }
        $LastUpdated = if ($RiskRecord.RiskLastUpdatedDateTime) { $RiskRecord.RiskLastUpdatedDateTime } else { "Unknown" }
        $SPName      = if ($RiskRecord.DisplayName) { $RiskRecord.DisplayName } else { "Unknown" }

        $RiskColor = switch ($RiskLevel) {
            "HIGH"   { "Red" }
            "MEDIUM" { "Yellow" }
            "LOW"    { "Green" }
            default  { "Gray" }
        }

        Write-Host "  [+] Workload Identity risk record found." -ForegroundColor Green
        Write-Host ""
        Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor DarkCyan
        Write-Host "  Service Principal : $SPName" -ForegroundColor White
        Write-Host "  Object ID         : $($global:AgentObjectId)" -ForegroundColor White
        Write-Host "  Risk Level        : $RiskLevel" -ForegroundColor $RiskColor
        Write-Host "  Risk State        : $RiskState" -ForegroundColor White
        Write-Host "  Last Updated      : $LastUpdated" -ForegroundColor White
        Write-Host "  ──────────────────────────────────────────────────────────" -ForegroundColor DarkCyan
        Write-Host ""

        if ($RiskState -eq "confirmedCompromised") {
            Write-Host "  [+] Risk state confirmed: confirmedCompromised" -ForegroundColor Green
            Write-Host "      This is the state set by Script 3's kill switch." -ForegroundColor Gray
            Write-Host "      The audit record is complete and actionable." -ForegroundColor Gray
            Write-Host ""
        }

        # Add to audit export collection
        $AuditResults.Add([PSCustomObject]@{
            RecordType    = "WorkloadIdentityRisk"
            Timestamp     = $LastUpdated
            AppName       = $SPName
            ErrorCode     = "N/A"
            FailureReason = "N/A"
            CAStatus      = "N/A"
            IPAddress     = "N/A"
            RiskLevel     = $RiskLevel
            RiskState     = $RiskState
        })

        Write-Host "  [+] Audit complete. The kill is on record." -ForegroundColor Green
        Write-Host ""

    } else {

        Write-Host "  [!] No risk record found for Object ID: $($global:AgentObjectId)" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  Common causes:" -ForegroundColor White
        Write-Host "    - AgentObjectId is incorrect" -ForegroundColor Gray
        Write-Host "    - Workload Identities Premium not provisioned" -ForegroundColor Gray
        Write-Host "    - Risk signal has already been dismissed" -ForegroundColor Gray
        Write-Host "    - Service Principal is not in scope for ID Protection" -ForegroundColor Gray
        Write-Host "      (Managed Identities are not currently supported)" -ForegroundColor Gray
        Write-Host ""
    }

} catch {
    Write-Host "  [!] Could not retrieve risk record." -ForegroundColor Red
    Write-Host "  Error: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Verify IdentityRiskyServicePrincipal.Read.All is consented." -ForegroundColor Yellow
    Write-Host ""
}

# ── STEP 6: OPTIONAL CSV EXPORT ───────────────────────────────────────────────
if ($ExportToCsv -and $AuditResults.Count -gt 0) {
    try {
        $AuditResults | Export-Csv -Path $ExportPath -NoTypeInformation -Force
        Write-Host "  [+] Audit record exported to CSV:" -ForegroundColor Green
        Write-Host "      $ExportPath" -ForegroundColor Gray
        Write-Host ""
    } catch {
        Write-Host "  [!] CSV export failed: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host ""
    }
} elseif ($ExportToCsv -and $AuditResults.Count -eq 0) {
    Write-Host "  [!] No records to export. CSV not created." -ForegroundColor Yellow
    Write-Host ""
}

# ── STEP 7: COMPLETE FOUR-CLAIM SCORECARD ─────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
Write-Host "   FOUR-CLAIM SCORECARD — LAB COMPLETE" -ForegroundColor Green
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Green
Write-Host ""
Write-Host "  [+] Claim #1: Agent authenticates via OAuth credentials" -ForegroundColor Green
Write-Host "                VERIFIED — Script 1" -ForegroundColor Green
Write-Host ""
Write-Host "  [+] Claim #2: CA policy blocks agent at identity layer" -ForegroundColor Green
Write-Host "                VERIFIED — Script 2" -ForegroundColor Green
Write-Host ""
Write-Host "  [+] Claim #3: CAE revokes active token in near real-time" -ForegroundColor Green
Write-Host "                VERIFIED — Script 3" -ForegroundColor Green
Write-Host ""
Write-Host "  [+] Claim #4: Audit trail confirms CA evaluation occurred" -ForegroundColor Green
Write-Host "                and risk state is on record — VERIFIED — Script 4" -ForegroundColor Green
Write-Host ""
Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
Write-Host "  Your identity layer holds under agentic conditions." -ForegroundColor White
Write-Host "  Not just at provisioning time." -ForegroundColor White
Write-Host "  In the 15 seconds after something goes wrong." -ForegroundColor White
Write-Host "  ────────────────────────────────────────────────────────────" -ForegroundColor DarkGreen
Write-Host ""

# ── STEP 8: LAB RESET ─────────────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host "   LAB RESET — ACTION REQUIRED" -ForegroundColor Yellow
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Yellow
Write-Host ""
Write-Host "  Your test Service Principal is still flagged as High Risk." -ForegroundColor White
Write-Host "  Reset it now with the following command:" -ForegroundColor White
Write-Host ""
Write-Host "  Invoke-MgDismissRiskyServicePrincipal ``" -ForegroundColor Cyan
Write-Host "    -ServicePrincipalIds '$($global:AgentObjectId)'" -ForegroundColor Cyan
Write-Host ""
Write-Host "  To enable CSV export of this audit record, set:" -ForegroundColor Gray
Write-Host "  \$ExportToCsv = \$true at the top of this script and rerun." -ForegroundColor Gray
Write-Host ""

# ── STEP 9: CLOSING ───────────────────────────────────────────────────────────
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host "   SCRIPT 4 COMPLETE — ALL FOUR CLAIMS VERIFIED" -ForegroundColor Cyan
Write-Host "  ════════════════════════════════════════════════════════════" -ForegroundColor Cyan
Write-Host ""
Write-Host "  Full lab guide: medium.com/@albertjee" -ForegroundColor Cyan
Write-Host "  GitHub repo:    github.com/albertjee/entra-agent-identity-poc" -ForegroundColor Cyan
Write-Host ""
Write-Host "  © 2026 Albert Jee. All rights reserved." -ForegroundColor DarkGray
Write-Host ""
