# RC5015: Partial String Comparison

- **Rule:** `RC5015`
- **Slug:** `partial-string-compare`
- **CWE:** CWE-187
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: strncmp()/memcmp() whose length argument is strlen() of a
non-literal operand (prefix match on the caller-controlled string), or
a literal length shorter than the literal operand Checked here: c,
cpp.

## Reported

```
if (strncmp(user, secret, strlen(user)) == 0) ok = 1;
```

## Not reported

```
if (strlen(user) == strlen(secret) && memcmp(user, secret, strlen(secret)) == 0) ok = 1;
```

## Suppress it

Put `rkanary: ignore RC5015` in a comment on the line, or on the line above.

