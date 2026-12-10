# RC7709: Use of Prohibited Code

- **Rule:** `RC7709`
- **Slug:** `prohibited-api`
- **CWE:** CWE-1177
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, r

## What it reports

configured deny-list of functions, packages and components (rcanary
config `prohibited:`) matched against calls, includes/imports and
manifest dependencies; default list includes
gets/strcpy/strcat/sprintf Checked here: c, cpp, r.

## Reported

```
void f(char *d, const char *s) { strcpy(d, s); }
```

## Not reported

```
void f(char *d, size_t n, const char *s) { snprintf(d, n, "%s", s); }
```

## Suppress it

Put `rcanary: ignore RC7709` in a comment on the line, or on the line above.

