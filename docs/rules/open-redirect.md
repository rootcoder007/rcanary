# RC4141: URL Redirection to Untrusted Site

- **Rule:** `RC4141`
- **Slug:** `open-redirect`
- **CWE:** CWE-601
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

taint: request data (plumber req$args/req$body, shiny input$, Flask
request.args, Express req.query, $_GET) -> redirect sink (plumber
res$setHeader("Location", .), res$status 3xx; Flask redirect();
res.redirect(); PHP header("Location: ".$x); Java sendRedirect) with
no allowlist or relative-path check (startsWith "/" and not "//")
dominating it Checked here: r, python, javascript, typescript, php,
java.

## Reported

```
res$setHeader("Location", req$args$to)
```

## Not reported

```
res$setHeader("Location", if (req$args$to %in% allowed) req$args$to else "/")
```

## Suppress it

Put `rkanary: ignore RC4141` in a comment on the line, or on the line above.

