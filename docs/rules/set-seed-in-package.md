# RC4079: Incorrect Usage of Seeds in Pseudo-Random Number Generator (PRNG)

- **Rule:** `RC4079`
- **Slug:** `set-seed-in-package`
- **CWE:** CWE-335
- **Severity:** warning
- **Precision:** high
- **Languages:** r

## What it reports

set.seed() called inside package code (R/ directory, rc_package_code)
outside tests/examples/vignettes; it overwrites the user's RNG stream
and makes later secrets reproducible. Also
RNGkind("Wichmann-Hill"/"Marsaglia-Multicarry"). Checked here: r.

## Reported

```
f <- function() { set.seed(1); sample(n) }
```

## Not reported

```
f <- function(seed = NULL) withr::with_seed(seed, sample(n))
```

## Suppress it

Put `rkanary: ignore RC4079` in a comment on the line, or on the line above.

