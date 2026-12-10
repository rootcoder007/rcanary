# RC4001: Path Traversal: '...' (Triple Dot)

- **Rule:** `RC4001`
- **Slug:** `single-pass-dotdot-strip`
- **CWE:** CWE-32, CWE-33, CWE-34, CWE-35
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

tainted path passed through a single-pass dot-strip
(sub/gsub/str_remove whose pattern contains '..' or './', fixed or
regex) and then reaches a file sink: the strip collapses '....//' back
to '../'; RC1004 already flags it because gsub is a propagator, the
new rule names the bad filter Checked here: r.

## Reported

```
readLines(gsub('../', '', input$f, fixed = TRUE))
```

## Not reported

```
readLines(file.path(base, basename(input$f)))
```

## Suppress it

Put `rcanary: ignore RC4001` in a comment on the line, or on the line above.

