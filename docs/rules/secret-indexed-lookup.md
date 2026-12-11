# RC8034: Improper Protection of Physical Side Channels

- **Rule:** `RC8034`
- **Slug:** `secret-indexed-lookup`
- **CWE:** CWE-1300
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Aggregate of secret-dependent-branch (CWE-1255) plus secret-indexed
table lookup: array subscript expression containing a secret-named
variable (sbox[key ^ x], T[k[i]]) in C/C++ or HDL. Checked here: c,
cpp.

## Reported

```
y = sbox[pt[i] ^ key[i]];
```

## Not reported

```
y = bitsliced_sbox(pt[i] ^ key[i]);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC8034` in a comment on the line, or on the line above.

