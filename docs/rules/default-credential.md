# RC4253: Use of Default Credentials

- **Rule:** `RC4253`
- **Slug:** `default-credential`
- **CWE:** CWE-1392
- **Severity:** error
- **Precision:** high
- **Languages:** dockerfile, yaml, r, python

## What it reports

Credential-named fields (user|password|passwd|secret|token|key) set to
well-known default literals (admin, root, password, changeme, default,
test, postgres, guest, 1234, empty) in code, config,
docker-compose/Dockerfile ENV; Sys.getenv/os.getenv fallback defaults
holding such literals. Checked here: dockerfile, yaml, r, python.

## Reported

```
ENV POSTGRES_PASSWORD=postgres
```

## Not reported

```
ENV POSTGRES_PASSWORD_FILE=/run/secrets/pg
```

## Suppress it

Put `rkanary: ignore RC4253` in a comment on the line, or on the line above.

