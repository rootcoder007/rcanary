# RC4154: Improper Neutralization of HTTP Headers for Scripting Syntax

- **Rule:** `RC4154`
- **Slug:** `header-script-injection`
- **CWE:** CWE-644
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, php, python

## What it reports

taint: request header values (req$HTTP_USER_AGENT, HTTP_REFERER,
HTTP_X_FORWARDED_*, request.headers, $_SERVER["HTTP_*"]) -> HTML
output sinks (htmltools::HTML, shiny renderUI with HTML, Flask
Markup/|safe, res.send of string, echo) or reflected into response
headers without escaping Checked here: r, php, python.

## Reported

```
HTML(paste0("<p>You came from ", req$HTTP_REFERER, "</p>"))
```

## Not reported

```
tags$p("You came from ", req$HTTP_REFERER)
```

## Suppress it

Put `rkanary: ignore RC4154` in a comment on the line, or on the line above.

