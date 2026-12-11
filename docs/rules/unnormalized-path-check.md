# RC4002: Improper Resolution of Path Equivalence

- **Rule:** `RC4002`
- **Slug:** `unnormalized-path-check`
- **CWE:** CWE-41, CWE-42, CWE-43, CWE-44, CWE-45, CWE-46, CWE-47, CWE-48, CWE-49, CWE-50, CWE-51, CWE-52, CWE-53, CWE-54, CWE-55, CWE-57, CWE-58, CWE-69, CWE-72
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

tainted path used in a guard (if/stopifnot) via startsWith(), ==, %in%,
grepl('^..'), endsWith(), tools::file_ext() without
normalizePath()/fs::path_real() on the same value, and the same value
reaches a file sink; uses cfg.R control-dependence Checked here: r.

## Reported

```
if (startsWith(input$f, base)) readLines(input$f)
```

## Not reported

```
p <- normalizePath(input$f, mustWork = TRUE); if (startsWith(p, base)) readLines(p)
```

## Suppress it

Put `rkanary: ignore RC4002` in a comment on the line, or on the line above.

