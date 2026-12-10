# RC4258: Use of Singular Authentication Artifact for Multiple User Sessions

- **Rule:** `RC4258`
- **Slug:** `shared-auth-token`
- **CWE:** CWE-1467
- **Severity:** warning
- **Precision:** low
- **Languages:** r

## What it reports

Login handler that returns a token not generated inside the handler:
module-level/package-level token variable (created at load) returned
for every authentication. Checked here: r.

## Reported

```
TOKEN <- openssl::rand_bytes(32); login <- function(u,p) if (ok(u,p)) TOKEN
```

## Not reported

```
login <- function(u,p) if (ok(u,p)) openssl::rand_bytes(32)
```

## Suppress it

Put `rcanary: ignore RC4258` in a comment on the line, or on the line above.

