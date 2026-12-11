# RC4165: Incomplete Denylist to Cross-Site Scripting

- **Rule:** `RC4165`
- **Slug:** `denylist-xss-filter`
- **CWE:** CWE-692
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

hand-written denylist sanitiser:
gsub/sub/str_replace/re.sub/replace/str_replace with patterns naming
"script", "javascript:", "onerror", "onload", "<iframe" applied to a
value that later reaches an HTML sink (RC1014 sinks, innerHTML, |safe,
echo) without htmltools::htmlEscape/html.escape/escapeHTML Checked
here: r, python, javascript, typescript.

## Reported

```
HTML(gsub("<script>", "", input$msg))
```

## Not reported

```
htmltools::htmlEscape(input$msg)
```

## Suppress it

Put `rkanary: ignore RC4165` in a comment on the line, or on the line above.

