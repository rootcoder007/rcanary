# RC4041: Overly Restrictive Regular Expression

- **Rule:** `RC4041`
- **Slug:** `narrow-validation-regex`
- **CWE:** CWE-186
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

Validation regex literals known to reject valid values: email/domain
TLD quantifiers {2,3}/{2,4}, name fields restricted to ASCII [A-Za-z]
with no Unicode class, phone/postcode patterns with a fixed country
format, used in a reject guard Checked here: r, python, javascript,
typescript.

## Reported

```
if (!grepl("^[A-Za-z]+$", name)) stop("invalid name")
```

## Not reported

```
if (!grepl("^[\\p{L}' -]+$", name, perl = TRUE)) stop("invalid name")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4041` in a comment on the line, or on the line above.

