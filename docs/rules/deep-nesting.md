# RC4237: Excessively Deep Nesting

- **Rule:** `RC4237`
- **Slug:** `deep-nesting`
- **CWE:** CWE-1124
- **Severity:** note
- **Precision:** high
- **Languages:** r, c, cpp, java, javascript, typescript

## What it reports

block nesting depth > 5 in a function (if/for/while/switch/tryCatch)
Checked here: r, c, cpp, java, javascript, typescript.

## Reported

```
if (a) { for (i in x) { if (b) { while (c) { if (d) { if (e) { g() } } } } } }
```

## Not reported

```
if (a && b && c && d && e) g()
```

## Suppress it

Put `rcanary: ignore RC4237` in a comment on the line, or on the line above.

