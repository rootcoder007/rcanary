# RC4085: Inefficient Algorithmic Complexity

- **Rule:** `RC4085`
- **Slug:** `algorithmic-complexity`
- **CWE:** CWE-407
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

Aggregate: RC1016 redos (CWE-1333) plus quadratic patterns on
input-sized data: R x <- c(x, ...)/rbind()/cbind()/paste0(acc, ...)
accumulation inside for/while/repeat over input; Python s += str in
loop, list.insert(0, ...) in loop, `in list` membership inside loop
over request data; JS array.includes/indexOf inside loop over input;
Java String += in loop; Python/Java hash tables keyed by attacker
strings without randomised hashing (PYTHONHASHSEED=0) Checked here: r,
python.

## Reported

```
for (row in rows) out <- rbind(out, parse(row))
```

## Not reported

```
out <- do.call(rbind, lapply(rows, parse))
```

## Suppress it

Put `rcanary: ignore RC4085` in a comment on the line, or on the line above.

