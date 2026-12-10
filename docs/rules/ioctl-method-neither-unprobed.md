# RC5125: Improper Address Validation in IOCTL with METHOD NEITHER I/O Control Code

- **Rule:** `RC5125`
- **Slug:** `ioctl-method-neither-unprobed`
- **CWE:** CWE-781
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp

## What it reports

CTL_CODE(..., METHOD_NEITHER, ...) defined and the
IRP_MJ_DEVICE_CONTROL handler reads
Parameters.DeviceIoControl.Type3InputBuffer or Irp->UserBuffer without
ProbeForRead/ProbeForWrite inside __try Checked here: c, cpp.

## Reported

```
#define IOCTL_X CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_NEITHER, FILE_ANY_ACCESS)
```

## Not reported

```
#define IOCTL_X CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
```

## Suppress it

Put `rcanary: ignore RC5125` in a comment on the line, or on the line above.

