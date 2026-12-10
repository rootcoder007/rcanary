# RC4208: Improper Restriction of Rendered UI Layers or Frames

- **Rule:** `RC4208`
- **Slug:** `missing-frame-protection`
- **CWE:** CWE-1021
- **Severity:** warning
- **Precision:** low
- **Languages:** nginx, apache

## What it reports

HTTP responses/apps without X-Frame-Options or CSP frame-ancestors:
plumber/shiny apps never setting the header, nginx/Apache config
without add_header X-Frame-Options/Content-Security-Policy, Django
XFrameOptionsMiddleware removed Checked here: nginx, apache.

## Reported

```
server { listen 443 ssl; server_name app.example.org; }
```

## Not reported

```
server { listen 443 ssl; server_name app.example.org; add_header X-Frame-Options DENY; }
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4208` in a comment on the line, or on the line above.

