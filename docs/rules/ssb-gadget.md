# RC5172: Exposure of Sensitive Information caused by Incorrect Data Forwarding during Transient Execution

- **Rule:** `RC5172`
- **Slug:** `ssb-gadget`
- **CWE:** CWE-1422
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Store-bypass gadget: store to a pointer/slot followed shortly by a load
from the same slot whose result is used as an array index
(secret-dependent), in code handling untrusted input, with no
speculation barrier. Checked here: c, cpp.

## Reported

```
*p = safe; v = t[*p * 64];
```

## Not reported

```
*p = safe; _mm_lfence(); v = t[*p * 64];
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5172` in a comment on the line, or on the line above.

