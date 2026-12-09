# RC1011: A non-cryptographic RNG builds a secret

- **Rule:** `RC1011`
- **Slug:** `weak-rng`
- **CWE:** CWE-330
- **Severity:** warning
- **Precision:** medium

## What it reports

sample(), runif() or rnorm() builds a value whose name says it is a secret; the Mersenne-Twister stream is predictable. Use openssl::rand_bytes().

## Suppress it

```r
# rcanary: ignore RC1011
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

