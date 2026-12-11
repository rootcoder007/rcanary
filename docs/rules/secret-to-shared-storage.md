# RC4200: Storage of Sensitive Data in a Mechanism without Access Control

- **Rule:** `RC4200`
- **Slug:** `secret-to-shared-storage`
- **CWE:** CWE-921
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, java

## What it reports

secret-named value (token, password, key, credentials) written with
writeLines/saveRDS/write/cat/fwrite/fopen to shared locations (/tmp,
tempdir() under shared TMPDIR, ~/Desktop, external storage
getExternalStorageDirectory, MODE_WORLD_READABLE) Checked here: r,
python, java.

## Reported

```
saveRDS(token, "/tmp/token.rds")
```

## Not reported

```
saveRDS(token, file.path(tools::R_user_dir("app", "config"), "token.rds"))
```

## Suppress it

Put `rkanary: ignore RC4200` in a comment on the line, or on the line above.

