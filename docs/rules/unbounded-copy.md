# RC3002: strcpy() or strcat() writes without a bound

- **Rule:** `RC3002`
- **Slug:** `unbounded-copy`
- **CWE:** CWE-120, CWE-119
- **Severity:** warning
- **Precision:** medium
- **Languages:** c

## What it reports

strcpy() and strcat() write without a bound; a longer source overflows
the destination buffer.

## Reported

```
void f(char *s) { char b[8]; strcpy(b, s); }
```

## Not reported

```
void f(char *s) { char b[8]; snprintf(b, sizeof b, "%s", s); }
```

## Suppress it

Put `rcanary: ignore RC3002` in a comment on the line, or on the line above.

