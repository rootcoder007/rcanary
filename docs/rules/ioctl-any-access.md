# RC5126: Exposed IOCTL with Insufficient Access Control

- **Rule:** `RC5126`
- **Slug:** `ioctl-any-access`
- **CWE:** CWE-782
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

CTL_CODE with FILE_ANY_ACCESS for state-changing IOCTLs; IoCreateDevice
without IoCreateDeviceSecure/SDDL; Linux unlocked_ioctl handler with
no capable()/ns_capable() check on privileged cmds; udev rule
MODE="0666" for the device node Checked here: c, cpp.

## Reported

```
CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
```

## Not reported

```
CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_ACCESS)
```

## Suppress it

Put `rkanary: ignore RC5126` in a comment on the line, or on the line above.

