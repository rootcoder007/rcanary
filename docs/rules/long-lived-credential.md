# RC6037: Generation of Credential with Long Expiration

- **Rule:** `RC6037`
- **Slug:** `long-lived-credential`
- **CWE:** CWE-1472
- **Severity:** note
- **Precision:** medium
- **Languages:** javascript, typescript, bash, python

## What it reports

Credential lifetime literals above a threshold: jwt.sign expiresIn >
30d, exp = now + > 30 days, openssl req/x509 -days > 398 for leaf
certs, API token TTL constants > 90 days. Checked here: javascript,
typescript, bash, python.

## Reported

```
jwt.sign(p, k, {expiresIn: "3650d"})
```

## Not reported

```
jwt.sign(p, k, {expiresIn: "1h"})
```

## Suppress it

Put `rcanary: ignore RC6037` in a comment on the line, or on the line above.

