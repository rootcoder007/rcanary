# RC4019: Improper Neutralization of Substitution Characters

- **Rule:** `RC4019`
- **Slug:** `glue-template-injection`
- **CWE:** CWE-153
- **Severity:** error
- **Precision:** high
- **Languages:** r

## What it reports

New taint sink: untrusted source -> template argument (arg 1 / ...) of
glue::glue(), glue::glue_data(), glue::glue_sql(),
stringr::str_glue(); glue evaluates {expr} as R code, so a tainted
template is code execution. Shell $( ) and backtick substitution stays
under RC1001 Checked here: r.

## Reported

```
glue::glue(input$template)
```

## Not reported

```
glue::glue("Hello {name}", name = input$name)
```

## Suppress it

Put `rkanary: ignore RC4019` in a comment on the line, or on the line above.

