# avd-image-precheck

A read-only pre-sysprep check for Windows golden images, focused on the
security agents that quietly break a fleet when they are captured wrong.

## The problem this catches

Security agents enroll to their cloud console on first start. Enrollment writes
a host identity to disk or registry. If that happens **during the image build**,
the identity gets captured into the image, and every desktop cloned from it
reports under the same identity.

The result is merged or missing per-host telemetry across the entire fleet. Your
EDR console shows one machine where there should be four hundred.

What makes this dangerous is that it is invisible in testing. Deploy a single
desktop from the bad image and everything works. The fault only appears at
scale, which is how it survives from one image generation to the next.

## What it checks

| Check | Blocker condition |
|---|---|
| CrowdStrike Falcon | Sensor holds an Agent ID, meaning it has contacted the cloud |
| Qualys Cloud Agent | A HostID GUID has been written |
| Splunk Universal Forwarder | `instance.cfg` contains a forwarder GUID |
| Pending reboot | CBS or Windows Update reboot flag is set |
| Sysprep state | `GeneralizationState` is not 7 |
| Appx packages | Per-user packages that are not provisioned for all users |

The last one is not agent related but is the most common cause of an outright
sysprep failure on Windows 11.

## Usage

Run elevated on the build VM, immediately before sysprep.

```powershell
.\Test-ImageReadiness.ps1
.\Test-ImageReadiness.ps1 -Json | Out-File readiness.json
```

Exit code is `0` when the image is clean and `1` when blockers are present, so
it can gate an automated build.

## Output

```
Check                       Status  Detail
-----                       ------  ------
CrowdStrike Falcon          Blocker Sensor holds an Agent ID. It has contacted the cloud.
Qualys Cloud Agent          Pass    Installed with no HostID present.
Splunk Universal Forwarder  Blocker instance.cfg contains a forwarder GUID.
Pending reboot              Pass    No reboot pending.
Sysprep state               Pass    Image has not been generalized.
Appx packages               Warning 3 package(s) installed per-user but not provisioned.

BLOCKERS - clear these before sysprep:
  CrowdStrike Falcon: Reinstall with NO_START=1 and VDI=1, or run csctl to clear the AID before capture.
  Splunk Universal Forwarder: Stop the service and delete instance.cfg. It is regenerated per host on next start.
```

## The right fix, not the workaround

Clearing identity at capture time works, but the better answer is not to create
it. Install Falcon with `NO_START=1` and `VDI=1` so the sensor never starts
during the build. Do not activate the Qualys agent until first boot. Leave the
Splunk forwarder stopped so `instance.cfg` is never generated.

This script is the safety net for images where that was not done.

## Requirements

- Windows 10 / 11 or Windows Server
- PowerShell 5.1, run elevated

## Notes

The script modifies nothing. Registry paths for the Falcon Agent ID and the
Qualys HostID vary by sensor version, so verify them against your own build
before relying on this in an automated pipeline.
