# RC5022: Observable Internal Behavioral Discrepancy

- **Rule:** `RC5022`
- **Slug:** `early-exit-compare`
- **CWE:** CWE-206
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, javascript, typescript, java, python

## What it reports

Hand-written element-by-element comparison loop over a secret-named
buffer (mac|tag|hmac|signature|token|key) that breaks/returns on the
first mismatch (for ... if (a[i] != b[i]) return 0); each step is
observable through timing Checked here: c, cpp, javascript,
typescript, java, python.

## Reported

```
for (i = 0; i < n; i++) if (tag[i] != exp[i]) return 0;
```

## Not reported

```
unsigned char d = 0; for (i = 0; i < n; i++) d |= tag[i] ^ exp[i]; return d == 0;
```

## Suppress it

Put `rkanary: ignore RC5022` in a comment on the line, or on the line above.

