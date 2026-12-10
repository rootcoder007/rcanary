# RC4037: Collapse of Data into Unsafe Value

- **Rule:** `RC4037`
- **Slug:** `strip-dotdot`
- **CWE:** CWE-182
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

AST shape:
gsub()/sub()/stringr::str_remove()/str_remove_all()/str_replace_all()
with a literal pattern matching ../ or ..\\ (e.g. "../", "\\.\\./",
"..", fixed or regex) and empty replacement, used once (not in a loop
to fixpoint); the result is a path filter that collapses ....// into
../ Checked here: r.

## Reported

```
f <- gsub("../", "", input$f, fixed = TRUE)
```

## Not reported

```
f <- basename(input$f)
```

## Suppress it

Put `rcanary: ignore RC4037` in a comment on the line, or on the line above.

