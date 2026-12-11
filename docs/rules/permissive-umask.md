# RC4612: Insecure Inherited Permissions

- **Rule:** `RC4612`
- **Slug:** `permissive-umask`
- **CWE:** CWE-277
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: Sys.umask() with a literal that clears the group/other write mask
("0", "000", "002", "0002"). C: umask(0)/umask(002). Checked here: r,
c, cpp.

## Reported

```
Sys.umask("000")
```

## Not reported

```
Sys.umask("077")
```

## Suppress it

Put `rkanary: ignore RC4612` in a comment on the line, or on the line above.

