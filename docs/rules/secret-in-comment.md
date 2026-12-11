# RC7034: Inclusion of Sensitive Information in Source Code Comments

- **Rule:** `RC7034`
- **Slug:** `secret-in-comment`
- **CWE:** CWE-615
- **Severity:** warning
- **Precision:** medium
- **Languages:** *

## What it reports

comment tokens (R #, C/JS //, /* */, HTML <!-- -->, Python #) matching
credential patterns (password=, token:, api_key, BEGIN PRIVATE KEY,
AKIA..., ghp_...), internal hostnames/IPs (10/8, 172.16/12,
192.168/16, *.internal, *.local), or debug back-door notes; HTML
comments in shipped templates weighted higher Checked here: *.

## Reported

```
# db password: hunter2 on 10.0.3.7
```

## Not reported

```
# the password comes from DB_PASSWORD
```

## Suppress it

Put `rkanary: ignore RC7034` in a comment on the line, or on the line above.

