# RC5019: Unexpected Sign Extension

- **Rule:** `RC5019`
- **Slug:** `ctype-signed-char`
- **CWE:** CWE-194
- **Severity:** note
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: ctype function
(isalpha/isdigit/isspace/isalnum/isupper/islower/isxdigit/toupper/tolower)
whose argument is a char dereference (*p, s[i], CHAR(x)[i]) without an
(unsigned char) cast; also a char used directly as an array subscript
(table[c] where c is s[i]) Checked here: c, cpp.

## Reported

```
if (isdigit(s[i])) n++;
```

## Not reported

```
if (isdigit((unsigned char) s[i])) n++;
```

## Suppress it

Put `rcanary: ignore RC5019` in a comment on the line, or on the line above.

