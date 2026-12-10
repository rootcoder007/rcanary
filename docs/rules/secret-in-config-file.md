# RC4062: Password in Configuration File

- **Rule:** `RC4062`
- **Slug:** `secret-in-config-file`
- **CWE:** CWE-260
- **Severity:** error
- **Precision:** medium
- **Languages:** yaml, ini, json, toml, properties

## What it reports

Package file scan: .Renviron, inst/**/*.yml|yaml|ini|json|cfg|conf,
config.yml shipped in the package with a key matching the secret regex
and a non-placeholder value (rc_secret_value). Checked here: yaml,
ini, json, toml, properties.

## Reported

```
password: s3cr3tPassw0rd
```

## Not reported

```
password: ${DB_PASSWORD}
```

## Suppress it

Put `rcanary: ignore RC4062` in a comment on the line, or on the line above.

