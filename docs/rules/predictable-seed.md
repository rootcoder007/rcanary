# RC4617: Predictable Seed in Pseudo-Random Number Generator (PRNG)

- **Rule:** `RC4617`
- **Slug:** `predictable-seed`
- **CWE:** CWE-337
- **Severity:** warning
- **Precision:** high
- **Languages:** r, c, cpp

## What it reports

R: set.seed() argument contains Sys.time, Sys.getpid, proc.time,
Sys.Date, date(). C: srand/srandom/srand48 argument contains time(,
getpid(, clock(, gettimeofday. Checked here: r, c, cpp.

## Reported

```
set.seed(as.numeric(Sys.time()))
```

## Not reported

```
token <- openssl::rand_bytes(32)
```

## Suppress it

Put `rkanary: ignore RC4617` in a comment on the line, or on the line above.

