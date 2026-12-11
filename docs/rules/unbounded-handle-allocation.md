# RC4175: Allocation of File Descriptors or Handles Without Limits or Throttling

- **Rule:** `RC4175`
- **Slug:** `unbounded-handle-allocation`
- **CWE:** CWE-774
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, systemd

## What it reports

open/fopen/socket (C), file()/url()/socketConnection() (R) or open()
(Python) inside a loop whose bound derives from request/untrusted data
with no length cap; LimitNOFILE=infinity in systemd units Checked
here: r, python, systemd.

## Reported

```
for (f in req$body$files) cons[[f]] <- file(f, "r")
```

## Not reported

```
stopifnot(length(req$body$files) <= 20); for (f in req$body$files) { con <- file(f, "r"); x[[f]] <- readLines(con); close(con) }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4175` in a comment on the line, or on the line above.

