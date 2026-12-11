# RC4059: Plaintext Storage of a Password

- **Rule:** `RC4059`
- **Slug:** `cleartext-secret-storage`
- **CWE:** CWE-256, CWE-312, CWE-313, CWE-522, CWE-538
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Taint-like flow: variable whose name matches the secret regex (RC1006)
reaches a file-write sink (writeLines, cat(file=), write, write.csv,
saveRDS, save, yaml::write_yaml, jsonlite::write_json) without
keyring::key_set / encryption in between. Checked here: r.

## Reported

```
writeLines(password, "~/.myapp")
```

## Not reported

```
keyring::key_set_with_value("myapp", password = password)
```

## Suppress it

Put `rkanary: ignore RC4059` in a comment on the line, or on the line above.

