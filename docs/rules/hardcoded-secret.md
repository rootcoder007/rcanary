# RC1006: A credential is hardcoded

- **Rule:** `RC1006`
- **Slug:** `hardcoded-secret`
- **CWE:** CWE-798, CWE-259, CWE-318, CWE-531, CWE-540, CWE-541
- **Severity:** error
- **Precision:** medium
- **Languages:** r

## What it reports

A string literal that looks like a credential is assigned to a name
such as password, token or api_key.

## Reported

```
password <- "hunter2hunter2"
```

## Not reported

```
password <- Sys.getenv("APP_PASSWORD")
```

## Suppress it

Put `rkanary: ignore RC1006` in a comment on the line, or on the line above.

