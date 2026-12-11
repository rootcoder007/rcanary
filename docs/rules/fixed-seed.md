# RC4616: Same Seed in Pseudo-Random Number Generator (PRNG)

- **Rule:** `RC4616`
- **Slug:** `fixed-seed`
- **CWE:** CWE-336
- **Severity:** error
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: set.seed(<numeric literal>) in the same function that later assigns
a secret-named variable from sample/runif. C: srand(<literal>) /
srandom(<literal>). Checked here: r, c, cpp.

## Reported

```
set.seed(42); key <- sample(0:255, 32, TRUE)
```

## Not reported

```
key <- openssl::rand_bytes(32)
```

## Suppress it

Put `rkanary: ignore RC4616` in a comment on the line, or on the line above.

