# RC6027: Incomplete Model of Endpoint Features

- **Rule:** `RC6027`
- **Slug:** `regex-html-sanitizer`
- **CWE:** CWE-437
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php, java

## What it reports

Intermediary with an incomplete model of the endpoint: blocklist
HTML/SQL/shell sanitisers implemented with regex replace
(re.sub/gsub/str_replace/String.replaceAll/preg_replace on '<script',
'javascript:', 'on\w+=', 'DROP', ';') instead of a parser-based
sanitiser (DOMPurify, bleach/nh3, htmltools::htmlEscape, OWASP Java
HTML Sanitizer, parameterised queries) Checked here: r, python,
javascript, typescript, php, java.

## Reported

```
clean <- gsub("<script.*?>.*?</script>", "", x, ignore.case = TRUE)
```

## Not reported

```
clean <- htmltools::htmlEscape(x)
```

## Suppress it

Put `rkanary: ignore RC6027` in a comment on the line, or on the line above.

