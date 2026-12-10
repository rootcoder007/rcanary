# RC7032: J2EE Misconfiguration: Plaintext Password in Configuration File

- **Rule:** `RC7032`
- **Slug:** `plaintext-config-password`
- **CWE:** CWE-555
- **Severity:** error
- **Precision:** high
- **Languages:** properties, yaml, xml

## What it reports

Keys matching password|passwd|pwd|secret with a literal non-placeholder
value (not ${...}, ENC(...), empty) in J2EE/Spring config files.
Checked here: properties, yaml, xml.

## Reported

```
spring.datasource.password=hunter2
```

## Not reported

```
spring.datasource.password=${DB_PASSWORD}
```

## Suppress it

Put `rcanary: ignore RC7032` in a comment on the line, or on the line above.

