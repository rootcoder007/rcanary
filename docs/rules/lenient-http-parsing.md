# RC7023: Inconsistent Interpretation of HTTP Requests

- **Rule:** `RC7023`
- **Slug:** `lenient-http-parsing`
- **CWE:** CWE-444
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript, json, dockerfile, text, ini, nginx

## What it reports

Lenient HTTP parsing that lets front and back ends disagree: Node
http.createServer({ insecureHTTPParser: true }) or
--insecure-http-parser; HAProxy option
accept-invalid-http-request/response; nginx ignore_invalid_headers
off, underscores_in_headers on; Apache HttpProtocolOptions Unsafe;
proxy_http_version 1.0 to a keep-alive backend; Envoy
allow_chunked_length true Checked here: javascript, typescript, json,
dockerfile, text, ini, nginx.

## Reported

```
http.createServer({ insecureHTTPParser: true }, app)
```

## Not reported

```
http.createServer(app)
```

## Suppress it

Put `rkanary: ignore RC7023` in a comment on the line, or on the line above.

