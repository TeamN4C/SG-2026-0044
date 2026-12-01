# CVE-2026-58837 Companion Device Manager PoC

This repository reproduces the Companion Device Manager path of
`CVE-2026-58837`, an Android Background Activity Launch (BAL) policy bypass.

The vulnerable `CompanionDeviceManagerService.associate()` path did not verify
that an unprivileged caller was in the foreground before allowing
`AssociationRequestsProcessor` to create a system-owned activity
`PendingIntent`. The PendingIntent explicitly allows creator-side background
activity starts and targets `CompanionAssociationActivity`. A background app
can receive it through `onAssociationPending()` and launch the fixed CDM system
UI despite its own background state.

This project covers only the CDM path. The OSV record contains additional BAL
fix locations that are outside this repository's scope.

## Security meaning

The PoC demonstrates a local BAL policy/capability bypass classified by Android
as a High-severity EoP. It launches the immutable, fixed
`CompanionAssociationActivity`; it does not provide arbitrary Activity launch,
root access, system-UID code execution, or arbitrary code execution.

No privileged permission is requested. The app must declare the
`android.software.companion_device_setup` feature because
`AssociationRequestsProcessor` checks it before creating the PendingIntent.
The tested request is non-self-managed and has no device profile.

The path was validated on phone AVDs. Watches are excluded because
`FEATURE_WATCH` devices reject third-party non-self-managed requests before the
system UI PendingIntent is created.

## Verified environments

| Expected result | Android/API | Security patch | Product/fingerprint |
| --- | --- | --- | --- |
| Vulnerable | Android 16 / API 36 | `2025-07-05` | `google/sdk_gphone64_x86_64/emu64xa:16/BE2A.250530.026.F3/13894323:userdebug/dev-keys` |
| Patched | Android 17 / API 37, SDK full 37.2 | `2026-09-05` | `google/sdk_gphone16k_x86_64/emu64xa16k:17/CP41.260831.007/16416850:userdebug/dev-keys` |

The Android Security Bulletin assigns the fix to the `2026-11-01` patch level,
while the tested Android 17 AVD reports `2026-09-05`. Patch presence on that
image is established by the exact source-added `SecurityException`, blocked
background callback/UI path, successful foreground control, and agreement with
the public AOSP diff. Do not infer fix presence from the displayed SPL alone.

The vulnerable and patched runs use different Android major versions. This is
a limitation of the dynamic differential; attribution to the fix is supported
by the AOSP source diff and the exact patched exception.

## Contents

- `android/`: buildable target-SDK-36 Android application.
- `artifacts/CVE-2026-58837-lab.apk`: prebuilt test APK.
- `run-poc.ps1`: build, install, execute, collect, and evaluate the PoC.
- `evidence/`: preserved vulnerable, patched-background, and patched-foreground
  raw logs.
- `SHA256SUMS.txt`: SHA-256 hashes for the distributed files.

Prebuilt APK SHA-256:

```text
00403AE7F8DD98BE582FBF52F416F95157A2C33260A93B277A77CE98BC74B765
```

## Requirements

- Windows PowerShell 5.1 or PowerShell 7
- Android SDK Platform Tools (`adb` in `PATH`)
- Android SDK with API 36 when rebuilding
- Android Studio JBR or another Gradle-compatible JDK
- A phone-form-factor AVD or owned test device

Set the SDK and JDK paths when they are not already configured:

```powershell
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"
$env:JAVA_HOME = "C:\Program Files\Android\Android Studio\jbr"
```

List connected devices:

```powershell
adb devices
```

## Run

Run the background test on the vulnerable target:

```powershell
Set-Location "C:\path\to\CVE-2026-58837-poc"
.\run-poc.ps1 `
    -Serial emulator-5554 `
    -Mode background `
    -Expected vulnerable `
    -ResultsDirectory results-vulnerable `
    -SkipBuild
```

Run the same background test on the patched target:

```powershell
.\run-poc.ps1 `
    -Serial emulator-5556 `
    -Mode background `
    -Expected patched `
    -ResultsDirectory results-patched-background `
    -SkipBuild
```

Run the patched foreground control:

```powershell
.\run-poc.ps1 `
    -Serial emulator-5556 `
    -Mode foreground `
    -Expected patched `
    -ResultsDirectory results-patched-foreground `
    -SkipBuild
```

Remove `-SkipBuild` to rebuild the APK from `android/`. Use `-SkipInstall` only
when the same APK is already installed. Use `-Expected observe` to collect
evidence without enforcing a vulnerable or patched verdict.

The script clears logcat, force-stops the PoC and CDM packages, launches the
selected mode, waits for the delayed `associate()` call, and writes the
following files to the selected result directory:

- `summary.json`
- `summary.txt`
- `logcat.txt`
- `activities.txt`
- `getprop.txt`
- `am-start.txt`
- `install.txt` when installation is performed

## Expected differential

| Target/mode | Process state indicator | Expected result |
| --- | --- | --- |
| Vulnerable background | importance `400` | callback and IntentSender received; `BAL_ALLOW_ALLOWLISTED_UID`; CDM UI becomes top-resumed |
| Patched background | importance `400` | `SecurityException: Caller must be in foreground to associate`; no callback or CDM UI |
| Patched foreground | importance `100` | callback, IntentSender, and CDM UI work normally |

`RunningAppProcessInfo.importance` and the service's internal UID process-state
value are different numeric domains. The PoC uses task backgrounding,
importance, the exact patched exception, the BAL verdict, and the foreground
control together rather than treating importance as the patched predicate.

## References

- Android Security Bulletin:
  https://source.android.com/docs/security/bulletin/2026/2026-11-01/
- Android OSV:
  https://osv.dev/vulnerability/ASB-A-525133623
- Android 16 public backport:
  https://android.googlesource.com/platform/frameworks/base/+/a5fd26078dbabcb9693d1db6713fc0ef0f6de4b0
- Android 17 public backport:
  https://android.googlesource.com/platform/frameworks/base/+/f064617cb9ccfa6f15490cb1d466fd68deebedf6

