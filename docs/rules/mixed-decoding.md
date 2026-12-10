# RC4031: Improper Handling of Mixed Encoding

- **Rule:** `RC4031`
- **Slug:** `mixed-decoding`
- **CWE:** CWE-175
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

The same variable decoded with two different source encodings in one
function: R iconv(x, from = A) and iconv(x, from = B) or Encoding(x)
<- set to different values; Python x.decode("utf-8") and
x.decode("latin-1") on the same name Checked here: r, python.

## Reported

```
a <- iconv(x, "latin1", "UTF-8"); b <- iconv(x, "UTF-8", "ASCII")
```

## Not reported

```
a <- iconv(x, "latin1", "UTF-8"); b <- iconv(a, "UTF-8", "ASCII")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4031` in a comment on the line, or on the line above.

