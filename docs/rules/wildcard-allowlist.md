# RC4038: Permissive List of Allowed Inputs

- **Rule:** `RC4038`
- **Slug:** `wildcard-allowlist`
- **CWE:** CWE-183
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, nginx, apache

## What it reports

Wildcard allowlists: CORS Access-Control-Allow-Origin "*" set via
res$setHeader/plumber pr_set_cors/Flask-CORS origins="*"/Express
cors() with credentials; Django ALLOWED_HOSTS = ["*"]; allowlist regex
literals containing .* or unescaped '.' in host patterns; nginx
add_header Access-Control-Allow-Origin * Checked here: r, python,
javascript, typescript, nginx, apache.

## Reported

```
res$setHeader("Access-Control-Allow-Origin", "*")
```

## Not reported

```
res$setHeader("Access-Control-Allow-Origin", "https://app.example.org")
```

## Suppress it

Put `rcanary: ignore RC4038` in a comment on the line, or on the line above.

