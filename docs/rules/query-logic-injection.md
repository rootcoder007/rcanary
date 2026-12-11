# RC4205: Improper Neutralization of Special Elements in Data Query Logic

- **Rule:** `RC4205`
- **Slug:** `query-logic-injection`
- **CWE:** CWE-943
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

aggregate of RC1003 sql-injection plus taint into NoSQL/XPath/LDAP
query text: mongolite $find()/$aggregate()/$update() query string
built with paste/sprintf, xml2::xml_find_all/XML::xpathApply path,
LDAP filter strings Checked here: r, python, javascript, typescript.

## Reported

```
m$find(paste0('{"user":"', input$u, '"}'))
```

## Not reported

```
m$find(jsonlite::toJSON(list(user = input$u), auto_unbox = TRUE))
```

## Suppress it

Put `rkanary: ignore RC4205` in a comment on the line, or on the line above.

