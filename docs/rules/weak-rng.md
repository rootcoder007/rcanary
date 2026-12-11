# RC1011: A non-cryptographic RNG builds a secret

- **Rule:** `RC1011`
- **Slug:** `weak-rng`
- **CWE:** CWE-330, CWE-338
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

sample(), runif() or rnorm() builds a value whose name says it is a
secret; the Mersenne-Twister stream is predictable. Use
openssl::rand_bytes().

## Reported

```
token <- sample(1e6, 1)
```

## Not reported

```
token <- openssl::rand_bytes(16)
```

## Suppress it

Put `rkanary: ignore RC1011` in a comment on the line, or on the line above.

