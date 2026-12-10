# RC5110: Use of Low-Level Functionality

- **Rule:** `RC5110`
- **Slug:** `forbidden-low-level-call`
- **CWE:** CWE-695
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp

## What it reports

R package C/C++ calling functions CRAN/Writing R Extensions forbid:
exit, _exit, abort, printf/puts/putchar/fprintf(stdout|stderr),
srand/rand/random, non-API R entry points (SETLENGTH, DATAPTR on
non-ALTREP-safe use, SET_TYPEOF, R_lsInternal...); Java EJB classes
using Thread, ServerSocket, java.io.File, System.exit, synchronized
Checked here: c, cpp.

## Reported

```
if (n < 0) exit(1);
```

## Not reported

```
if (n < 0) Rf_error("n must be non-negative");
```

## Suppress it

Put `rcanary: ignore RC5110` in a comment on the line, or on the line above.

