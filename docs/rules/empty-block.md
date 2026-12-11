# RC4221: Empty Code Block

- **Rule:** `RC4221`
- **Slug:** `empty-block`
- **CWE:** CWE-1071
- **Severity:** note
- **Precision:** high
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

empty block `{}` as body of if/else/for/while/function (excluding
commented intentional no-ops) Checked here: r, c, cpp, java,
javascript, typescript.

## Reported

```
if (is.null(x)) {}
```

## Not reported

```
if (is.null(x)) stop("x is required")
```

## Suppress it

Put `rkanary: ignore RC4221` in a comment on the line, or on the line above.

