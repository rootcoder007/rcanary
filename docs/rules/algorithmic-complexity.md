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

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4085` in a comment on the line, or on the line above.

