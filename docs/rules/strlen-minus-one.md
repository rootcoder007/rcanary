# RC5017: Integer Underflow (Wrap or Wraparound)

- **Rule:** `RC5017`
- **Slug:** `strlen-minus-one`
- **CWE:** CWE-191
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: strlen(X) - 1, or a size_t/unsigned variable minus a constant,
used inside a [] subscript or as a length argument
(memcpy/strncpy/malloc), with no preceding test that strlen(X) > 0 /
the variable is non-zero in the same function Checked here: c, cpp.

## Reported

```
if (s[strlen(s) - 1] == '\n') s[strlen(s) - 1] = 0;
```

## Not reported

```
size_t n = strlen(s); if (n > 0 && s[n - 1] == '\n') s[n - 1] = 0;
```

## Suppress it

Put `rkanary: ignore RC5017` in a comment on the line, or on the line above.

