# RC4143: Unchecked Input for Loop Condition

- **Rule:** `RC4143`
- **Slug:** `tainted-loop-bound`
- **CWE:** CWE-606
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp, python

## What it reports

taint: untrusted source (commandArgs, Sys.getenv, readline, request
data, file contents; C atoi/strtol of argv/getenv/read buffer) -> loop
bound (R for over seq_len(n)/1:n, while (i < n), rep(n), replicate(n);
C for/while condition) with no upper-bound comparison or min()
dominating the loop Checked here: r, c, cpp, python.

## Reported

```
n <- as.integer(req$args$n); for (i in seq_len(n)) work(i)
```

## Not reported

```
n <- min(as.integer(req$args$n), 100L); for (i in seq_len(n)) work(i)
```

## Suppress it

Put `rcanary: ignore RC4143` in a comment on the line, or on the line above.

