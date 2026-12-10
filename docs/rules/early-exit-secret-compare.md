# RC8013: Incorrect Comparison Logic Granularity

- **Rule:** `RC8013`
- **Slug:** `early-exit-secret-compare`
- **CWE:** CWE-1254
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, r

## What it reports

Loop comparing secret-named buffers element by element
(key|token|mac|pass|hash|sig|digest) with return/break on first
mismatch; C memcmp/strcmp/strncmp, R ==/identical(), Python ==, on
such operands; HDL: FSM comparing key bytes per state with early exit
on mismatch. Checked here: c, cpp, r.

## Reported

```
for(i=0;i<n;i++) if(mac[i]!=exp[i]) return 0;
```

## Not reported

```
d = 0; for(i=0;i<n;i++) d |= mac[i]^exp[i]; return d == 0;
```

## Suppress it

Put `rcanary: ignore RC8013` in a comment on the line, or on the line above.

