# RC4056: Improper Handling of Extra Parameters

- **Rule:** `RC4056`
- **Slug:** `query-string-concat`
- **CWE:** CWE-235
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) interpolated into a URL query string by
paste0/sprintf/glue/f-string/template literal/concatenation ("&x=" +
v) without URLencode(reserved =
TRUE)/curl_escape/urlencode/encodeURIComponent/http_build_query, so
'&' and '=' inject duplicate parameters (HTTP parameter pollution)
Checked here: r, python, javascript, typescript, php.

## Reported

```
httr::GET(paste0(api, "?user=", input$user))
```

## Not reported

```
httr::GET(api, query = list(user = input$user))
```

## Suppress it

Put `rcanary: ignore RC4056` in a comment on the line, or on the line above.

