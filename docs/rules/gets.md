# RC3001: gets() reads without a bound

- **Rule:** `RC3001`
- **Slug:** `gets`
- **CWE:** CWE-242
- **Severity:** error
- **Precision:** high
- **Languages:** c

## What it reports

gets() has no bound and was removed from C11; it cannot be used safely.

## Reported

```
void f(void) { char b[8]; gets(b); }
```

## Not reported

```
void f(void) { char b[8]; fgets(b, sizeof b, stdin); }
```

## Suppress it

Put `rcanary: ignore RC3001` in a comment on the line, or on the line above.

