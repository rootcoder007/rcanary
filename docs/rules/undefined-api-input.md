# RC5076: Undefined Behavior for Input to API

- **Rule:** `RC5076`
- **Slug:** `undefined-api-input`
- **CWE:** CWE-475
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C: <ctype.h> is*/to* called with a plain char expression (char
variable, *p, s[i]) without an (unsigned char) cast;
memcpy/strcpy/strncpy/sprintf where source and destination share the
same base identifier (overlap); qsort/bsearch with NULL base and n>0
literal Checked here: c, cpp.

## Reported

```
if (isdigit(s[i])) n++;
```

## Not reported

```
if (isdigit((unsigned char) s[i])) n++;
```

## Suppress it

Put `rcanary: ignore RC5076` in a comment on the line, or on the line above.

