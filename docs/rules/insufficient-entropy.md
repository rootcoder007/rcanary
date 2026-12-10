# RC4077: Insufficient Entropy

- **Rule:** `RC4077`
- **Slug:** `insufficient-entropy`
- **CWE:** CWE-331
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

aggregate of short-random-secret (334), weak-rng (RC1011/338),
predictable-seed (337), plus secrets built from low-entropy sets
(sample(0:9, n) / random.choice(digits) for tokens). Checked here: r,
python.

## Reported

```
pin <- paste(sample(0:9, 4, TRUE), collapse = "")
```

## Not reported

```
pin <- sprintf("%06d", openssl::rand_num(1) * 1e6)
```

## Suppress it

Put `rcanary: ignore RC4077` in a comment on the line, or on the line above.

