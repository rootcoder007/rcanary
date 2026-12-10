# RC4026: Improper Neutralization of Internal Special Elements

- **Rule:** `RC4026`
- **Slug:** `single-pass-strip`
- **CWE:** CWE-164, CWE-165, CWE-794
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

Single-pass removal of an internal security token with empty
replacement, not looped to a fixpoint: R gsub/str_remove_all, Python
str.replace/re.sub, JS replaceAll/replace(/g), PHP str_replace, Java
replace of "../", "..", "<script", "javascript:", "' OR" (nesting
rebuilds the token: <scr<script>ipt>) Checked here: r, python,
javascript, typescript, php, java.

## Reported

```
x <- gsub("<script>", "", input$x, fixed = TRUE)
```

## Not reported

```
x <- htmltools::htmlEscape(input$x)
```

## Suppress it

Put `rcanary: ignore RC4026` in a comment on the line, or on the line above.

