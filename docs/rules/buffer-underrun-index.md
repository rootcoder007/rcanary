# RC5129: Access of Memory Location Before Start of Buffer

- **Rule:** `RC5129`
- **Slug:** `buffer-underrun-index`
- **CWE:** CWE-786
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

index or pointer that can be negative used to write/read: constant
negative subscript, buf[i-1] with no i>0 guard, index from a search
returning -1 (strcspn/find/npos/asInteger) used unchecked, p - n off a
buffer start Checked here: c, cpp.

## Reported

```
int i = find(s, c); buf[i] = 0;
```

## Not reported

```
int i = find(s, c); if (i >= 0) buf[i] = 0;
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5129` in a comment on the line, or on the line above.

