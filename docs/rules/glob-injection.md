# RC4021: Improper Neutralization of Wildcards or Matching Symbols

- **Rule:** `RC4021`
- **Slug:** `glob-injection`
- **CWE:** CWE-155
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

New taint sinks: untrusted source -> Sys.glob() arg 1, unlink() arg 1
(unlink expands wildcards), list.files(pattern=), dir(pattern=), and
SQL LIKE built by paste into a DBI query; sanitizer glob2rx() on an
escaped literal, fixed=TRUE, or gsub escaping [*?%_] Checked here: r.

## Reported

```
unlink(file.path(cache, input$name), recursive = TRUE)
```

## Not reported

```
unlink(file.path(cache, basename(input$name)), recursive = TRUE, expand = FALSE)
```

## Suppress it

Put `rcanary: ignore RC4021` in a comment on the line, or on the line above.

