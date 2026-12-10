# RC5005: Buffer Underwrite

- **Rule:** `RC5005`
- **Slug:** `buffer-underwrite`
- **CWE:** CWE-124
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Write via subscript buf[i - k] or *(p - k) or a pointer decremented in
a loop (p--, --p) with an assignment target, where no comparison of
i/p against 0 or the buffer start appears in the function Checked
here: c, cpp.

## Reported

```
while (*p == ' ') *p-- = 0;
```

## Not reported

```
while (p > s && *p == ' ') *p-- = 0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5005` in a comment on the line, or on the line above.

