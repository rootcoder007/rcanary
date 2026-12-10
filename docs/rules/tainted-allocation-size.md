# RC4083: Uncontrolled Resource Consumption

- **Rule:** `RC4083`
- **Slug:** `tainted-allocation-size`
- **CWE:** CWE-400, CWE-789
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Taint (commandArgs/Sys.getenv/readline/request objects) -> allocation
size argument of
numeric()/integer()/character()/vector(length=)/rep(times=,length.out=)/matrix(nrow=,ncol=)/array(dim=)/seq_len()/raw()
or loop bound, with no upper-bound comparison on the path; children
CWE-409 (decompression-bomb) and CWE-1333 (RC1016) cover other
resources Checked here: r.

## Reported

```
n <- as.integer(req$args$n); x <- numeric(n)
```

## Not reported

```
n <- min(as.integer(req$args$n), 1e5L); x <- numeric(match.arg(as.character(n), c("10", "100")))
```

## Suppress it

Put `rcanary: ignore RC4083` in a comment on the line, or on the line above.

