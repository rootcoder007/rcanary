# RC4263: Improper Handling of Windows Device Names

- **Rule:** `RC4263`
- **Slug:** `windows-device-name`
- **CWE:** CWE-67
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

RC1004 taint flow, but basename() must not clear the path kind for
Windows reserved names (CON, PRN, AUX, NUL, COM1-9, LPT1-9); keep
fs::path_sanitize as the only full clear Checked here: r.

## Reported

```
writeLines(x, file.path(out, basename(input$f)))
```

## Not reported

```
writeLines(x, file.path(out, fs::path_sanitize(input$f)))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4263` in a comment on the line, or on the line above.

