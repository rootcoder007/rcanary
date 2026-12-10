# RC5136: Use of Out-of-range Pointer Offset

- **Rule:** `RC5136`
- **Slug:** `unchecked-pointer-offset`
- **CWE:** CWE-823
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

pointer arithmetic p + off / p[off] where off comes from untrusted data
(header field, asInteger(), network) and is not range-checked against
the buffer length Checked here: c, cpp.

## Reported

```
char *q = buf + hdr.off;
```

## Not reported

```
if (hdr.off >= len) return -1; char *q = buf + hdr.off;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5136` in a comment on the line, or on the line above.

