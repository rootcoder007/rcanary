# RC1009: Archive extraction can escape the target directory

- **Rule:** `RC1009`
- **Slug:** `zip-slip`
- **CWE:** CWE-22
- **Severity:** error
- **Precision:** high
- **Languages:** r

## What it reports

untar() or unzip() extracts an archive whose entry names are not
validated, so a crafted archive can write outside the target
directory.

## Reported

```
untar(commandArgs(TRUE)[1], exdir = tempdir())
```

## Not reported

```
untar("data.tar", exdir = tempdir())
```

## Suppress it

Put `rcanary: ignore RC1009` in a comment on the line, or on the line above.

