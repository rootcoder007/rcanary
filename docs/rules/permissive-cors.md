# RC4204: Permissive Cross-domain Security Policy with Untrusted Domains

- **Rule:** `RC4204`
- **Slug:** `permissive-cors`
- **CWE:** CWE-942
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript, nginx, xml

## What it reports

CORS: Access-Control-Allow-Origin "*" together with Allow-Credentials
true, or origin reflected from request
(res$setHeader("Access-Control-Allow-Origin", req$HTTP_ORIGIN));
Flask-CORS origins="*" with supports_credentials; cors({origin:
true}); crossdomain.xml <allow-access-from domain="*"/> Checked here:
r, python, javascript, typescript, nginx, xml.

## Reported

```
res$setHeader("Access-Control-Allow-Origin", req$HTTP_ORIGIN)
```

## Not reported

```
res$setHeader("Access-Control-Allow-Origin", "https://app.example.org")
```

## Suppress it

Put `rkanary: ignore RC4204` in a comment on the line, or on the line above.

