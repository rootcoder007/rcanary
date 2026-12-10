# RC4092: Unimplemented or Unsupported Feature in UI

- **Rule:** `RC4092`
- **Slug:** `unused-security-option`
- **CWE:** CWE-447
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

Security option accepted but not implemented: a function/CLI parameter
named
verify|ssl|secure|tls|encrypt|validate|check_signature|auth|sanitize|escape
(or argparse/optparse flag of that name) that is never referenced in
the function body or never read after parsing; R formals unused in
body (codetools); stub bodies (pass, NotImplemented, TODO) behind such
a flag Checked here: r.

## Reported

```
download <- function(url, dest, verify = TRUE) download.file(url, dest)
```

## Not reported

```
download <- function(url, dest, verify = TRUE) { if (!verify) warning("TLS verification off"); download.file(url, dest) }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4092` in a comment on the line, or on the line above.

