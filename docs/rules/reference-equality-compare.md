# RC5149: Comparison Using Wrong Factors

- **Rule:** `RC5149`
- **Slug:** `reference-equality-compare`
- **CWE:** CWE-1025
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, java, python

## What it reports

wrong comparison factor: C/C++ == on char* strings or string literals,
Java == on String/boxed types, Python is with literals, R identical()
vs == on attributes-bearing objects in security checks Checked here:
c, cpp, java, python.

## Reported

```
if (s == "admin")
```

## Not reported

```
if (strcmp(s, "admin") == 0)
```

## Suppress it

Put `rcanary: ignore RC5149` in a comment on the line, or on the line above.

