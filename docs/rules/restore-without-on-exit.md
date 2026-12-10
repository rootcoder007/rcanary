# RC4625: Improper Cleanup on Thrown Exception

- **Rule:** `RC4625`
- **Slug:** `restore-without-on-exit`
- **CWE:** CWE-460
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

R: state changed by
options()/par()/setwd()/Sys.setenv()/Sys.setlocale()/sink()/set.seed
with the old value saved and restored by a later plain statement
rather than on.exit()/withr; C: see CWE-401 leak-on-r-error (Rf_error
longjmp skips cleanup) Checked here: r.

## Reported

```
old <- options(warn = 2); run(); options(old)
```

## Not reported

```
old <- options(warn = 2); on.exit(options(old), add = TRUE); run()
```

## Suppress it

Put `rcanary: ignore RC4625` in a comment on the line, or on the line above.

