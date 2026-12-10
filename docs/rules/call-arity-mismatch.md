# RC7513: Improper Handling of Parameters

- **Rule:** `RC7513`
- **Slug:** `call-arity-mismatch`
- **CWE:** CWE-233, CWE-685
- **Severity:** error
- **Precision:** high
- **Languages:** repo

## What it reports

Cross-language arity: number of arguments in .Call(sym, ...)/.External
in R/ versus the C function's parameter count and the nargs field of
its R_CallMethodDef registration in src/init.c; flag any mismatch or
an unregistered symbol called by string Checked here: repo.

## Reported

```
==> R/fit.R <==
fit <- function(x, y, w) .Call(C_fit, x, y, w)
==> src/init.c <==
static const R_CallMethodDef calls[] = { {"C_fit", (DL_FUNC) &fit, 2}, {NULL, NULL, 0} };
```

## Not reported

```
==> R/fit.R <==
fit <- function(x, y) .Call(C_fit, x, y)
==> src/init.c <==
static const R_CallMethodDef calls[] = { {"C_fit", (DL_FUNC) &fit, 2}, {NULL, NULL, 0} };
```

## Suppress it

Put `rcanary: ignore RC7513` in a comment on the line, or on the line above.

