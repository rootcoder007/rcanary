# RC4013: Improper Neutralization of Line Delimiters

- **Rule:** `RC4013`
- **Slug:** `header-crlf-injection`
- **CWE:** CWE-144
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

Taint: request data (input$, req$, request$) or commandArgs/Sys.getenv
-> HTTP header value sinks res$setHeader() (arg 2),
httr::add_headers() values, curl::handle_setheaders() values, plumber
res$headers[[...]] assignment; sanitizer gsub() whose pattern contains
\r or \n with empty replacement, or URLencode() Checked here: r.

## Reported

```
res$setHeader("Location", req$args$next_url)
```

## Not reported

```
res$setHeader("Location", gsub("[\r\n]", "", req$args$next_url))
```

## Suppress it

Put `rcanary: ignore RC4013` in a comment on the line, or on the line above.

