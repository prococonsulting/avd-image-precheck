<#
.SYNOPSIS
    Checks whether a Windows golden image is safe to sysprep and capture.

.DESCRIPTION
    Security agents are the usual reason a captured image misbehaves. If an
    agent enrolls to its cloud console during the image build, it writes a host
    identity into the image. Every desktop cloned from that image then reports
    under the same identity, which silently merges or drops per-host telemetry
    across the whole fleet.

    The failure is invisible in testing, because a single deployed desktop works
    fine. It only appears at scale, which is why it survives image generations.

    This script checks the agents that most commonly cause it, plus the usual
    sysprep blockers, and reports what has to be cleared before capture.

    It is read only. Nothing is modified.

.PARAMETER Json
    Emit results as JSON instead of a table, for pipeline use.

.EXAMPLE
    .\Test-ImageReadiness.ps1

.EXAMPLE
    .\Test-ImageReadiness.ps1 -Json | Out-File readiness.json

.NOTES
    Run elevated on the build VM immediately before sysprep.
    Exit code 0 = ready, 1 = one or more blockers found.
#>

[CmdletBinding()]
param(
    [switch] $Json
)

$ErrorActionPreference = 'Stop'
$results = @()

function Add-Result {
    param(
        [string] $Check,
        [string] $Status,   # Pass, Blocker, Warning, Skipped
        [string] $Detail,
        [string] $Remediation = ''
    )

    $script:results += [pscustomobject]@{
        Check       = $Check
        Status      = $Status
        Detail      = $Detail
        Remediation = $Remediation
    }
}

# ---------------------------------------------------------------------------
# CrowdStrike Falcon
# A sensor that has contacted the cloud holds an Agent ID (AID). Capturing an
# image with an AID present clones that identity onto every desktop.
# ---------------------------------------------------------------------------
function Test-FalconSensor {
    $service = Get-Service -Name CSFalconService -ErrorAction SilentlyContinue

    if (-not $service) {
        Add-Result -Check 'CrowdStrike Falcon' -Status 'Skipped' `
                   -Detail 'Sensor not installed.'
        return
    }

    $csctl = Join-Path $env:ProgramFiles 'CrowdStrike\CSSensorSettings.exe'
    $agentIdPresent = $false

    # The AID lives in the sensor registry hive once enrollment completes.
    $simKey = 'HKLM:\SYSTEM\CrowdStrike\{9b03c1d9-3138-44ed-9fae-d9f4c034b88d}\{16e0423f-7058-48c9-a204-725362b67639}\Default'
    $aid = (Get-ItemProperty -Path $simKey -Name 'AG' -ErrorAction SilentlyContinue).AG

    if ($aid) { $agentIdPresent = $true }

    if ($agentIdPresent) {
        Add-Result -Check 'CrowdStrike Falcon' -Status 'Blocker' `
                   -Detail 'Sensor holds an Agent ID. It has contacted the cloud.' `
                   -Remediation 'Reinstall with NO_START=1 and VDI=1, or run csctl to clear the AID before capture.'
    }
    else {
        Add-Result -Check 'CrowdStrike Falcon' -Status 'Pass' `
                   -Detail 'Installed with no Agent ID present.'
    }
}

# ---------------------------------------------------------------------------
# Qualys Cloud Agent
# The agent writes a HostID GUID on first activation. Same cloning problem.
# ---------------------------------------------------------------------------
function Test-QualysAgent {
    $service = Get-Service -Name QualysAgent -ErrorAction SilentlyContinue

    if (-not $service) {
        Add-Result -Check 'Qualys Cloud Agent' -Status 'Skipped' `
                   -Detail 'Agent not installed.'
        return
    }

    $hostIdKey = 'HKLM:\SOFTWARE\Qualys\QualysAgent\HostID'
    $hostId = (Get-ItemProperty -Path $hostIdKey -ErrorAction SilentlyContinue).HostID

    if ($hostId) {
        Add-Result -Check 'Qualys Cloud Agent' -Status 'Blocker' `
                   -Detail "Agent holds HostID $hostId." `
                   -Remediation 'Stop the service and delete the HostID value so each clone re-registers.'
    }
    else {
        Add-Result -Check 'Qualys Cloud Agent' -Status 'Pass' `
                   -Detail 'Installed with no HostID present.'
    }
}

# ---------------------------------------------------------------------------
# Splunk Universal Forwarder
# instance.cfg carries a GUID that identifies the forwarder to the indexer.
# ---------------------------------------------------------------------------
function Test-SplunkForwarder {
    $service = Get-Service -Name SplunkForwarder -ErrorAction SilentlyContinue

    if (-not $service) {
        Add-Result -Check 'Splunk Universal Forwarder' -Status 'Skipped' `
                   -Detail 'Forwarder not installed.'
        return
    }

    $instanceCfg = Join-Path $env:ProgramFiles 'SplunkUniversalForwarder\etc\instance.cfg'

    if (Test-Path $instanceCfg) {
        $guidLine = Select-String -Path $instanceCfg -Pattern '^guid\s*=' -ErrorAction SilentlyContinue
        if ($guidLine) {
            Add-Result -Check 'Splunk Universal Forwarder' -Status 'Blocker' `
                       -Detail 'instance.cfg contains a forwarder GUID.' `
                       -Remediation 'Stop the service and delete instance.cfg. It is regenerated per host on next start.'
            return
        }
    }

    Add-Result -Check 'Splunk Universal Forwarder' -Status 'Pass' `
               -Detail 'No instance.cfg GUID present.'
}

# ---------------------------------------------------------------------------
# Sysprep blockers that are not agent related
# ---------------------------------------------------------------------------
function Test-PendingReboot {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )

    $pending = $paths | Where-Object { Test-Path $_ }

    if ($pending) {
        Add-Result -Check 'Pending reboot' -Status 'Blocker' `
                   -Detail 'A reboot is pending. Sysprep will fail or produce a broken image.' `
                   -Remediation 'Reboot and re-run this check.'
    }
    else {
        Add-Result -Check 'Pending reboot' -Status 'Pass' -Detail 'No reboot pending.'
    }
}

function Test-SysprepState {
    $key = 'HKLM:\SYSTEM\Setup\Status\SysprepStatus'
    $state = (Get-ItemProperty -Path $key -Name 'GeneralizationState' -ErrorAction SilentlyContinue).GeneralizationState

    if ($null -eq $state) {
        Add-Result -Check 'Sysprep state' -Status 'Warning' `
                   -Detail 'GeneralizationState not readable.'
        return
    }

    # 7 is the normal value for an image that has not been generalized yet.
    if ($state -eq 7) {
        Add-Result -Check 'Sysprep state' -Status 'Pass' -Detail 'Image has not been generalized.'
    }
    else {
        Add-Result -Check 'Sysprep state' -Status 'Warning' `
                   -Detail "GeneralizationState is $state." `
                   -Remediation 'A value other than 7 usually means sysprep already ran on this VM.'
    }
}

function Test-AppxProvisioning {
    # Per-user Appx packages that are not provisioned for all users are the
    # single most common cause of a sysprep failure on Windows 11.
    $provisioned = (Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue).DisplayName
    $installed   = (Get-AppxPackage -ErrorAction SilentlyContinue).Name | Sort-Object -Unique

    $orphans = $installed | Where-Object { $provisioned -notcontains $_ }

    if ($orphans.Count -gt 0) {
        Add-Result -Check 'Appx packages' -Status 'Warning' `
                   -Detail "$($orphans.Count) package(s) installed per-user but not provisioned." `
                   -Remediation 'Remove them, or expect sysprep to fail with a package error.'
    }
    else {
        Add-Result -Check 'Appx packages' -Status 'Pass' -Detail 'No unprovisioned per-user packages.'
    }
}

# ---------------------------------------------------------------------------

Test-FalconSensor
Test-QualysAgent
Test-SplunkForwarder
Test-PendingReboot
Test-SysprepState
Test-AppxProvisioning

if ($Json) {
    $results | ConvertTo-Json -Depth 3
}
else {
    $results | Format-Table Check, Status, Detail -AutoSize -Wrap

    $blockers = $results | Where-Object { $_.Status -eq 'Blocker' }

    if ($blockers) {
        Write-Host ""
        Write-Host "BLOCKERS - clear these before sysprep:"
        foreach ($b in $blockers) {
            Write-Host ("  {0}: {1}" -f $b.Check, $b.Remediation)
        }
    }
    else {
        Write-Host ""
        Write-Host "No blockers found. Image is safe to sysprep."
    }
}

$blockerCount = ($results | Where-Object { $_.Status -eq 'Blocker' }).Count
exit ([int]($blockerCount -gt 0))
