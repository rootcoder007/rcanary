# RC7504: Inconsistency Between Implementation and Documented Design

- **Rule:** `RC7504`
- **Slug:** `doc-references-missing-symbol`
- **CWE:** CWE-1068
- **Severity:** warning
- **Precision:** high
- **Languages:** repo

## What it reports

function/argument names cited in README, vignettes, design docs or man
pages that do not exist in NAMESPACE/exports/formals (doc -> code
cross-reference); R also runs tools::codoc Checked here: repo.

## Reported

```
==> DESCRIPTION <==
Package: demo
==> NAMESPACE <==
export(fit)
==> R/fit.R <==
fit <- function(x) x
==> README.md <==
Call `demo::fit_em(x)`.
```

## Not reported

```
==> DESCRIPTION <==
Package: demo
==> NAMESPACE <==
export(fit)
==> R/fit.R <==
fit <- function(x) x
==> README.md <==
Call `demo::fit(x)`.
```

## Suppress it

Put `rcanary: ignore RC7504` in a comment on the line, or on the line above.

