# RC1004: Untrusted input is used as a file path

- **Rule:** `RC1004`
- **Slug:** `path-traversal`
- **CWE:** CWE-22, CWE-23, CWE-24, CWE-25, CWE-26, CWE-27, CWE-28, CWE-29, CWE-30, CWE-31, CWE-36, CWE-37, CWE-38, CWE-39, CWE-40, CWE-66, CWE-73, CWE-99
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, java, php, go

## What it reports

A value derived from an untrusted source is used as a path by a file
function, allowing reads or writes outside the intended directory.

## Reported

```
readLines(commandArgs(TRUE)[1])
```

## Not reported

```
readLines(basename(commandArgs(TRUE)[1]))
```

## Suppress it

Put `rkanary: ignore RC1004` in a comment on the line, or on the line above.

