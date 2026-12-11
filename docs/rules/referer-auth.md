# RC4069: Using Referer Field for Authentication

- **Rule:** `RC4069`
- **Slug:** `referer-auth`
- **CWE:** CWE-293
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript

## What it reports

AST: if() condition reads req$HTTP_REFERER or
session$request$HTTP_REFERER (plumber/shiny/httpuv request env).
Checked here: r, python, javascript, typescript.

## Reported

```
if (grepl("example.org", req$HTTP_REFERER)) forward()
```

## Not reported

```
if (isTRUE(check_csrf(req))) forward()
```

## Suppress it

Put `rkanary: ignore RC4069` in a comment on the line, or on the line above.

