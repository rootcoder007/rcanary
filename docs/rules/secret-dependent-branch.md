# RC8014: Comparison Logic is Vulnerable to Power Side-Channel Attacks

- **Rule:** `RC8014`
- **Slug:** `secret-dependent-branch`
- **CWE:** CWE-1255
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Branch or early termination whose condition depends on secret-named
data during token/password evaluation: C if/?: on key[i] bits or on
per-byte compare of secret; HDL comparator on password/token signal
driving a state transition per bit/byte instead of single full-width
constant-time compare. Checked here: c, cpp.

## Reported

```
if (key[i] & 1) r = mul(r, b);
```

## Not reported

```
r = ct_select(key[i] & 1, mul(r, b), r);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8014` in a comment on the line, or on the line above.

