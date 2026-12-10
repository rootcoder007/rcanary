# RC3004: printf() uses a non-literal format string

- **Rule:** `RC3004`
- **Slug:** `format-string`
- **CWE:** CWE-134
- **Severity:** error
- **Precision:** medium
- **Languages:** c

## What it reports

printf() or Rprintf() is called with a format string that is not a
literal, so format specifiers from the data are interpreted.

## Reported

```
void f(char *s) { printf(s); }
```

## Not reported

```
void f(char *s) { printf("%s", s); }
```

## Suppress it

Put `rcanary: ignore RC3004` in a comment on the line, or on the line above.

