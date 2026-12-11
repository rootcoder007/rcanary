# RC7709: Use of Prohibited Code

- **Rule:** `RC7709`
- **Slug:** `prohibited-api`
- **CWE:** CWE-1177
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, r

## What it reports

configured deny-list of functions, packages and components (rkanary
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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7709` in a comment on the line, or on the line above.

