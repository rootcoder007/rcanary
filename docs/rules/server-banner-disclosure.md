# RC7011: Observable Behavioral Discrepancy With Equivalent Products

- **Rule:** `RC7011`
- **Slug:** `server-banner-disclosure`
- **CWE:** CWE-207
- **Severity:** note
- **Precision:** medium
- **Languages:** nginx, apache, ini, javascript, typescript

## What it reports

Version/fingerprint banners: nginx server_tokens on (or missing
server_tokens off), Apache ServerTokens Full/OS or ServerSignature On,
PHP expose_php = On, Express app without
app.disable("x-powered-by")/helmet, explicit Server/X-Powered-By
headers with a version string set in plumber/httpuv/Flask code Checked
here: nginx, apache, ini, javascript, typescript.

## Reported

```
server_tokens on;
```

## Not reported

```
server_tokens off;
```

## Suppress it

Put `rkanary: ignore RC7011` in a comment on the line, or on the line above.

