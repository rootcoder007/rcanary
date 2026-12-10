# RC4196: Hidden Functionality

- **Rule:** `RC4196`
- **Slug:** `hidden-bypass-switch`
- **CWE:** CWE-912
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

aggregate of b05 backdoor-compare/time-bomb/trojan-indicators plus:
auth/check functions that return TRUE early on an environment-variable
or magic-value switch (Sys.getenv("X_BYPASS")), undocumented plumber
routes or CLI flags absent from man/README Checked here: r, python.

## Reported

```
if (Sys.getenv("SKIP_AUTH") == "1") return(TRUE)
```

## Not reported

```
if (!authorised(user)) return(FALSE)
```

## Suppress it

Put `rcanary: ignore RC4196` in a comment on the line, or on the line above.

