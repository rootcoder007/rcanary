# RC7029: Exposure of Backup File to an Unauthorized Control Sphere

- **Rule:** `RC7029`
- **Slug:** `backup-file-exposed`
- **CWE:** CWE-530
- **Severity:** warning
- **Precision:** high
- **Languages:** repo

## What it reports

Backup/editor files (*.bak, *.old, *.orig, *~, *.swp, *.swo, #*#,
*.tmp, *.sav) committed in the repo, in web roots, or not excluded by
.Rbuildignore/.npmignore so they ship in the tarball. Checked here:
repo.

## Reported

```
x <- 1
```

## Suppress it

Put `rkanary: ignore RC7029` in a comment on the line, or on the line above.

