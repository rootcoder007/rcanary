# RC4048: Externally-Generated Error Message Containing Sensitive Information

- **Rule:** `RC4048`
- **Slug:** `unsanitized-errors-to-client`
- **CWE:** CWE-211, CWE-550
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

AST: options(shiny.sanitize.errors = FALSE),
options(shiny.fullstacktrace = TRUE), plumber
pr_set_debug(TRUE)/options(plumber.debug = TRUE) or pr$setDebug(TRUE)
in app/package code; plumber error handler returning
conditionMessage(e) or traceback to the client Checked here: r.

## Reported

```
options(shiny.sanitize.errors = FALSE)
```

## Not reported

```
options(shiny.sanitize.errors = TRUE)
```

## Suppress it

Put `rcanary: ignore RC4048` in a comment on the line, or on the line above.

