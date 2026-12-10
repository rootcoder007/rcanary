# RC5027: Improper Handling of Inconsistent Structural Elements

- **Rule:** `RC5027`
- **Slug:** `length-field-unchecked`
- **CWE:** CWE-240
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

aggregate of length-field checks: memcpy/memmove/fread/read length
argument taken from a field parsed out of the same input buffer
(hdr->len, buf[i]<<8|buf[i+1]) with no comparison against the buffer
size in the function. Checked here: c, cpp.

## Reported

```
memcpy(out, p + 4, hdr->len);
```

## Not reported

```
if (hdr->len > n - 4) return -1; memcpy(out, p + 4, hdr->len);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5027` in a comment on the line, or on the line above.

