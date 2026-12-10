# RC4140: Use of HTTP Request With Sensitive Query String

- **Rule:** `RC4140`
- **Slug:** `secret-in-query-string`
- **CWE:** CWE-598
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Outbound requests (httr GET/VERB, httr2 req_url_query, curl,
download.file, url(), requests.get, fetch) whose URL literal or query=
list has a key matching
api_key|key|token|password|secret|access_token; plumber/Flask GET
handlers whose parameters are named password/token; HTML <form
method="get"> containing a password input. Checked here: r, python,
javascript, typescript.

## Reported

```
httr::GET(u, query = list(api_key = key))
```

## Not reported

```
httr::GET(u, httr::add_headers(`X-Api-Key` = key))
```

## Suppress it

Put `rcanary: ignore RC4140` in a comment on the line, or on the line above.

