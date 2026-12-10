# RC4052: Omission of Security-relevant Information

- **Rule:** `RC4052`
- **Slug:** `auth-failure-unlogged`
- **CWE:** CWE-223
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Function whose name matches
login|auth|authorize|verify|permission|check_token with a failure
branch (return FALSE/NULL, stop(), status 401/403) and no logging call
(logger/log_*/flog.*/message/logging.*/console.*) anywhere in the
function Checked here: r, python.

## Reported

```
verify_token <- function(t) { if (!valid(t)) return(FALSE); TRUE }
```

## Not reported

```
verify_token <- function(t) { if (!valid(t)) { log_warn("invalid token"); return(FALSE) }; TRUE }
```

## Suppress it

Put `rcanary: ignore RC4052` in a comment on the line, or on the line above.

