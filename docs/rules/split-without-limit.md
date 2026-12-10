# RC4027: Improper Handling of Additional Special Element

- **Rule:** `RC4027`
- **Slug:** `split-without-limit`
- **CWE:** CWE-167
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

key=value or header parsing that splits on a delimiter without a limit
and takes element 2: R strsplit(x, "=")[[1]][2]; Python
x.split("=")[1] (no maxsplit); JS x.split("=")[1]; a value containing
the delimiter is silently truncated Checked here: r, python,
javascript, typescript.

## Reported

```
val <- strsplit(line, "=", fixed = TRUE)[[1]][2]
```

## Not reported

```
val <- sub("^[^=]*=", "", line)
```

## Suppress it

Put `rcanary: ignore RC4027` in a comment on the line, or on the line above.

