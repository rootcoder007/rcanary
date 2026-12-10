# RC4065: Improper Preservation of Permissions

- **Rule:** `RC4065`
- **Slug:** `permissions-not-preserved`
- **CWE:** CWE-281
- **Severity:** note
- **Precision:** low
- **Languages:** python, r

## What it reports

Copy/restore calls that drop or widen permissions: R
file.copy(copy.mode = FALSE) on secret-named paths; Python
shutil.copy/copyfile on key/credential paths (copyfile drops mode, use
copy2 + chmod); cp without -p in backup/restore scripts for key paths;
Go ioutil.WriteFile(path, data, 0644) after reading a 0600 file.
Checked here: python, r.

## Reported

```
shutil.copyfile("id_ed25519", backup)
```

## Not reported

```
shutil.copy2("id_ed25519", backup); os.chmod(backup, 0o600)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4065` in a comment on the line, or on the line above.

