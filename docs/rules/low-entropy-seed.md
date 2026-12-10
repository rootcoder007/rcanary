# RC5045: Insufficient Entropy in PRNG

- **Rule:** `RC5045`
- **Slug:** `low-entropy-seed`
- **CWE:** CWE-332
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, c, cpp, go, javascript, typescript, r

## What it reports

PRNG seeded with too little entropy:
srand/srandom/random.seed/set.seed/rand.Seed argument is a single
small-range source (getpid(), time(0) truncated, % 1000, a byte); Go
math/rand.Seed(time.Now().Unix()) for keys. Checked here: python, c,
cpp, go, javascript, typescript, r.

## Reported

```
random.seed(os.getpid())
```

## Not reported

```
secrets.token_bytes(32)
```

## Suppress it

Put `rcanary: ignore RC5045` in a comment on the line, or on the line above.

