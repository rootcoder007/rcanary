# RC5142: Numeric Range Comparison Without Minimum Check

- **Rule:** `RC5142`
- **Slug:** `missing-lower-bound`
- **CWE:** CWE-839
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, java

## What it reports

signed index/length compared only against an upper bound (if (i < N),
if (len > MAX) return) before use as subscript, size or offset;
asInteger() result checked only <= n Checked here: c, cpp, java.

## Reported

```
if (i < len) buf[i] = c;
```

## Not reported

```
if (i >= 0 && i < len) buf[i] = c;
```

## Suppress it

Put `rcanary: ignore RC5142` in a comment on the line, or on the line above.

