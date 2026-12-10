# RC4008: Improper Neutralization of Directives in Statically Saved Code

- **Rule:** `RC4008`
- **Slug:** `code-file-injection`
- **CWE:** CWE-96
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

taint -> writeLines()/cat(file=)/write() whose file argument is a
literal or path ending in .R, .r, .Rprofile, .Renviron, .Rmd, or under
R/ or inst/ (code later source()d/knitted) Checked here: r.

## Reported

```
cat(sprintf("key <- '%s'\n", input$v), file = 'settings.R')
```

## Not reported

```
saveRDS(list(key = input$v), file = 'settings.rds')
```

## Suppress it

Put `rcanary: ignore RC4008` in a comment on the line, or on the line above.

