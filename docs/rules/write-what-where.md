# RC5004: Write-what-where Condition

- **Rule:** `RC5004`
- **Slug:** `write-what-where`
- **CWE:** CWE-123
- **Severity:** error
- **Precision:** low
- **Languages:** c, cpp

## What it reports

Store through a pointer or subscript where both the offset/index and
the stored value derive from untrusted input in the same function
(fread/recv/read/RAW()/asInteger()/INTEGER()[k]/ntohl) with no bound
comparison on the offset: *(T *)(base + off) = v, base[off] = v;
aggregates RC3001/RC3002/RC3003 for the overflow causes Checked here:
c, cpp.

## Reported

```
*(uint32_t *)(buf + asInteger(off)) = (uint32_t) asInteger(val);
```

## Not reported

```
R_xlen_t o = asInteger(off); if (o < 0 || o + 4 > XLENGTH(b)) error("range"); memcpy(RAW(b) + o, &v, 4);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC5004` in a comment on the line, or on the line above.

