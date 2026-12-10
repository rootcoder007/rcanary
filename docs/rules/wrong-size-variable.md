# RC5109: Function Call With Incorrect Variable or Reference as Argument

- **Rule:** `RC5109`
- **Slug:** `wrong-size-variable`
- **CWE:** CWE-688
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

size argument derived from the source instead of the destination
(strncpy(dst, src, sizeof src), memcpy(dst, src, strlen(src)) with dst
a fixed array), same variable passed as both src and dst, loop index
variable of an outer loop used in an inner call Checked here: c, cpp.

## Reported

```
strncpy(dst, src, sizeof(src));
```

## Not reported

```
strncpy(dst, src, sizeof(dst) - 1); dst[sizeof(dst) - 1] = '\0';
```

## Suppress it

Put `rcanary: ignore RC5109` in a comment on the line, or on the line above.

