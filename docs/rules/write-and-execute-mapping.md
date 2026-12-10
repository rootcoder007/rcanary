# RC8065: CPU Hardware Not Configured to Support Exclusivity of Write and Execute Operations

- **Rule:** `RC8065`
- **Slug:** `write-and-execute-mapping`
- **CWE:** CWE-1252
- **Severity:** error
- **Precision:** high
- **Languages:** c, cpp, rust, go, make, text

## What it reports

Software: mmap/mprotect/VirtualAlloc/VirtualProtect with
PROT_WRITE|PROT_EXEC or PAGE_EXECUTE_READWRITE; linker flags -z
execstack / --no-nx; HDL: MPU/PMP configuration registers reset with
both W and X set, or core parameter disabling XN/NX support. Checked
here: c, cpp, rust, go, make, text.

## Reported

```
mmap(NULL, n, PROT_READ|PROT_WRITE|PROT_EXEC, MAP_PRIVATE|MAP_ANON, -1, 0);
```

## Not reported

```
p = mmap(NULL, n, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0); mprotect(p, n, PROT_READ|PROT_EXEC);
```

## Suppress it

Put `rcanary: ignore RC8065` in a comment on the line, or on the line above.

