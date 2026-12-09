# RC1009: Archive extraction can escape the target directory

- **Rule:** `RC1009`
- **Slug:** `zip-slip`
- **CWE:** CWE-22
- **Severity:** error
- **Precision:** high

## What it reports

untar() or unzip() extracts an archive whose entry names are not validated, so a crafted archive can write outside the target directory.

## Suppress it

```r
# rcanary: ignore RC1009
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

