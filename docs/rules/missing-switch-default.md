# RC4103: Missing Default Case in Multiple Condition Expression

- **Rule:** `RC4103`
- **Slug:** `missing-switch-default`
- **CWE:** CWE-478
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp, java, javascript, typescript, csharp

## What it reports

R: switch() whose result is used and that has no unnamed trailing
default argument (returns invisible NULL). C/C++/Java/JS/C#/Go: switch
block (balanced braces after switch(...)) with no default label.
Checked here: r, c, cpp, java, javascript, typescript, csharp.

## Reported

```
mode <- switch(type, a = 1, b = 2)
```

## Not reported

```
mode <- switch(type, a = 1, b = 2, stop("unknown type"))
```

## Suppress it

Put `rkanary: ignore RC4103` in a comment on the line, or on the line above.

