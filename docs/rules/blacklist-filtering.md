# RC4180: Incomplete Filtering of Special Elements

- **Rule:** `RC4180`
- **Slug:** `blacklist-filtering`
- **CWE:** CWE-791
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, php

## What it reports

tainted value passes through a removal blacklist
(gsub/sub/str_remove/replace/str_replace/preg_replace with a literal
token like '../', '<script>', ';', quote) before a
command/SQL/path/HTML sink, instead of an allowlist or escaper Checked
here: r, python, php.

## Reported

```
p <- gsub("../", "", input$p, fixed = TRUE); readLines(p)
```

## Not reported

```
p <- file.path(base, basename(input$p)); readLines(p)
```

## Suppress it

Put `rcanary: ignore RC4180` in a comment on the line, or on the line above.

