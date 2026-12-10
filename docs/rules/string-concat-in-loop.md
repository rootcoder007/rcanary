# RC4211: Creation of Immutable Text Using String Concatenation

- **Rule:** `RC4211`
- **Slug:** `string-concat-in-loop`
- **CWE:** CWE-1046
- **Severity:** note
- **Precision:** high
- **Languages:** r, java, csharp, javascript, typescript, python

## What it reports

string built by repeated concatenation inside a loop: s <- paste0(s, x)
/ s += x on String in for/while Checked here: r, java, csharp,
javascript, typescript, python.

## Reported

```
for (x in xs) s <- paste0(s, x)
```

## Not reported

```
s <- paste0(xs, collapse = "")
```

## Suppress it

Put `rcanary: ignore RC4211` in a comment on the line, or on the line above.

