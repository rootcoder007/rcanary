# RC3003: sprintf() writes without a bound

- **Rule:** `RC3003`
- **Slug:** `unbounded-sprintf`
- **CWE:** CWE-120
- **Severity:** warning
- **Precision:** medium
- **Languages:** c

## What it reports

sprintf() writes without a bound; a longer formatted result overflows
the destination buffer. Use snprintf().

## Reported

```
void f(char *s) { char b[8]; sprintf(b, "%s", s); }
```

## Not reported

```
void f(char *s) { char b[8]; snprintf(b, sizeof b, "%s", s); }
```

## Suppress it

Put `rkanary: ignore RC3003` in a comment on the line, or on the line above.

