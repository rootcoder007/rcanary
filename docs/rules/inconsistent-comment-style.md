# RC4231: Inappropriate Comment Style

- **Rule:** `RC4231`
- **Slug:** `inconsistent-comment-style`
- **CWE:** CWE-1113
- **Severity:** note
- **Precision:** low
- **Languages:** c, cpp

## What it reports

comment styles mixed against project convention: C `//` in code built
with -std=c89/c90, R roxygen `#'` on non-documentation lines or `##'`
mixed with `#'`, Doxygen /** */ vs /// mixed in one project Checked
here: c, cpp.

## Reported

```
/** doc */ int a(void);
/// doc
int b(void);
```

## Not reported

```
/** doc */ int a(void);
/** doc */ int b(void);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4231` in a comment on the line, or on the line above.

