# RC4064: Insecure Preserved Inherited Permissions

- **Rule:** `RC4064`
- **Slug:** `preserved-archive-permissions`
- **CWE:** CWE-278
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, bash, dockerfile

## What it reports

Archive extraction preserving modes from untrusted archives: R
untar(..., tar = "internal"|default) on a downloaded file without
later Sys.chmod; Python tarfile.extractall without filter='data'; tar
-xp / --same-permissions / --preserve in Shell/Dockerfile run. Checked
here: python, bash, dockerfile.

## Reported

```
tarfile.open(f).extractall(d)
```

## Not reported

```
tarfile.open(f).extractall(d, filter="data")
```

## Suppress it

Put `rcanary: ignore RC4064` in a comment on the line, or on the line above.

