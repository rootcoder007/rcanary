# RC5035: Incorrect Execution-Assigned Permissions

- **Rule:** `RC5035`
- **Slug:** `secret-file-loose-mode`
- **CWE:** CWE-279
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, c, cpp, r

## What it reports

Explicit permission-setting calls whose mode is looser than a mode set
earlier on the same path or than the process umask intent:
chmod/Sys.chmod/os.chmod with group/other bits after the file was
created 0600, or os.open/open(O_CREAT) mode 0644+ on files named
key/secret/token/credentials. Checked here: python, c, cpp, r.

## Reported

```
os.chmod("id_key", 0o644)
```

## Not reported

```
os.chmod("id_key", 0o600)
```

## Suppress it

Put `rkanary: ignore RC5035` in a comment on the line, or on the line above.

