# RC4053: Obscured Security-relevant Information by Alternate Name

- **Rule:** `RC4053`
- **Slug:** `log-noncanonical-name`
- **CWE:** CWE-224
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

Logging call that records a raw request field (req$args$x, input$path,
request.args) while the same function canonicalises that value
(normalizePath/realpath/os.path.realpath/path.resolve/user-id lookup)
and acts on the canonical form Checked here: r.

## Reported

```
log_info("read ", input$f); readLines(normalizePath(file.path(d, input$f)))
```

## Not reported

```
p <- normalizePath(file.path(d, input$f)); log_info("read ", p); readLines(p)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4053` in a comment on the line, or on the line above.

