# RC4068: Reliance on IP Address for Authentication

- **Rule:** `RC4068`
- **Slug:** `ip-based-auth`
- **CWE:** CWE-291, CWE-654
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

AST: if()/switch condition (or filter function) reads req$REMOTE_ADDR,
req$HTTP_X_FORWARDED_FOR, session$request$REMOTE_ADDR or
session$clientData$url_hostname and compares to a literal/allow-list
in plumber or shiny code. Checked here: r, python.

## Reported

```
if (req$REMOTE_ADDR %in% c("10.0.0.5")) return(admin_data())
```

## Not reported

```
if (isTRUE(verify_token(req$HTTP_AUTHORIZATION))) return(admin_data())
```

## Suppress it

Put `rcanary: ignore RC4068` in a comment on the line, or on the line above.

