# RC5132: Buffer Access with Incorrect Length Value

- **Rule:** `RC5132`
- **Slug:** `wrong-length-arg`
- **CWE:** CWE-805
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

length argument of
memcpy/memmove/strncpy/strncat/snprintf/fgets/read/recv not derived
from destination size: sizeof(pointer), constant larger than declared
dst size, strncat(d, s, sizeof d) Checked here: c, cpp.

## Reported

```
strncat(d, s, sizeof(d));
```

## Not reported

```
strncat(d, s, sizeof(d) - strlen(d) - 1);
```

## Suppress it

Put `rkanary: ignore RC5132` in a comment on the line, or on the line above.

