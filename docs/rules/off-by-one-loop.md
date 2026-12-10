# RC4606: Off-by-one Error

- **Rule:** `RC4606`
- **Slug:** `off-by-one-loop`
- **CWE:** CWE-193
- **Severity:** warning
- **Precision:** high
- **Languages:** c, cpp, r

## What it reports

C/C++: for-loop with condition i <= N where N is
XLENGTH()/LENGTH()/length()/size()/strlen() or a variable assigned
from them, and the body subscripts with i. R: for (i in 1:length(x)) /
1:nrow(x) / 1:ncol(x) / 0:length(x) (wrong on empty input; use
seq_along/seq_len) Checked here: c, cpp, r.

## Reported

```
for (R_xlen_t i = 0; i <= XLENGTH(x); i++) s += REAL(x)[i];
```

## Not reported

```
for (R_xlen_t i = 0; i < XLENGTH(x); i++) s += REAL(x)[i];
```

## Suppress it

Put `rcanary: ignore RC4606` in a comment on the line, or on the line above.

