# RC4192: Inappropriate Encoding for Output Context

- **Rule:** `RC4192`
- **Slug:** `wrong-context-encoding`
- **CWE:** CWE-838
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, html

## What it reports

escaper for one context used in another: htmlEscape()/markupsafe.escape
inside <script> or on* attributes, URLencode() into HTML, HTML-escaped
value in href/src without scheme check; template {{ x }} inside
<script> blocks Checked here: r, html.

## Reported

```
HTML(paste0("<script>var u='", htmlEscape(x), "'</script>"))
```

## Not reported

```
tags$script(HTML(paste0("var u=", jsonlite::toJSON(x, auto_unbox = TRUE), ";")))
```

## Suppress it

Put `rkanary: ignore RC4192` in a comment on the line, or on the line above.

