# RC4239: Inefficient CPU Computation

- **Rule:** `RC4239`
- **Slug:** `inefficient-computation`
- **CWE:** CWE-1176
- **Severity:** note
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

aggregate of inefficiency shapes: R vector growth in loops (x <- c(x,
v), rbind/cbind in loop), row-wise loop over data frame; Python str +=
in loop; C strlen() in loop condition; nested loop over same
collection for membership tests Checked here: r, c, cpp.

## Reported

```
for (i in 1:n) out <- c(out, f(i))
```

## Not reported

```
out <- vapply(seq_len(n), f, numeric(1))
```

## Suppress it

Put `rkanary: ignore RC4239` in a comment on the line, or on the line above.

