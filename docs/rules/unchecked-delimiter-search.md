# RC5013: Improper Handling of Missing Special Element

- **Rule:** `RC5013`
- **Slug:** `unchecked-delimiter-search`
- **CWE:** CWE-166
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, python, javascript, typescript

## What it reports

C: result of strchr/strrchr/strstr/memchr/strpbrk dereferenced,
incremented or subtracted without a NULL comparison; Python
s.index()/s.split(d)[1] without membership check; JS s.split(d)[1]
used without length check; R regmatches(...)[[1]][2]/strsplit(x,
d)[[1]][2] without length check (yields NA) Checked here: c, cpp,
python, javascript, typescript.

## Reported

```
char *v = strchr(kv, '=') + 1;
```

## Not reported

```
char *eq = strchr(kv, '='); if (!eq) return -1; char *v = eq + 1;
```

## Suppress it

Put `rkanary: ignore RC5013` in a comment on the line, or on the line above.

