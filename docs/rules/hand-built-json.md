# RC4022: Failure to Sanitize Paired Delimiters

- **Rule:** `RC4022`
- **Slug:** `hand-built-json`
- **CWE:** CWE-157
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> JSON/XML/HTML built by string interpolation
(paste0/sprintf/glue with { [ < quote characters in the literal;
Python f-string/format producing '{' or '<'; JS template literal) then
parsed, sent or written; sanitizer jsonlite::toJSON/xml2
nodes/json.dumps/JSON.stringify Checked here: r, python, javascript,
typescript.

## Reported

```
body <- paste0('{"q":"', input$q, '"}')
```

## Not reported

```
body <- jsonlite::toJSON(list(q = input$q), auto_unbox = TRUE)
```

## Suppress it

Put `rkanary: ignore RC4022` in a comment on the line, or on the line above.

