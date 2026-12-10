# RC5084: Return of Stack Variable Address

- **Rule:** `RC5084`
- **Slug:** `return-stack-address`
- **CWE:** CWE-562
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

Within one function: return &local; or return name; where name is
declared as a local (non-static) array (T name[N]) or as a pointer
assigned from &local/alloca(); C++ returning reference to a local.
Checked here: c, cpp.

## Reported

```
char *f(void) { char buf[64]; snprintf(buf, 64, "x"); return buf; }
```

## Not reported

```
char *f(void) { char *buf = R_alloc(64, 1); snprintf(buf, 64, "x"); return buf; }
```

## Suppress it

Put `rcanary: ignore RC5084` in a comment on the line, or on the line above.

