# RC4003: Path Equivalence: 'filedir*' (Wildcard)

- **Rule:** `RC4003`
- **Slug:** `tainted-glob`
- **CWE:** CWE-56
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

taint source -> wildcard-expanding sinks: unlink() with expand = TRUE
(default), Sys.glob(), list.files(pattern=), dir(pattern=),
fs::dir_ls(glob=); C: glob()/wordexp() with non-literal pattern
Checked here: r.

## Reported

```
unlink(file.path(cache, input$f))
```

## Not reported

```
unlink(file.path(cache, match.arg(input$f, cached_files)), expand = FALSE)
```

## Suppress it

Put `rcanary: ignore RC4003` in a comment on the line, or on the line above.

