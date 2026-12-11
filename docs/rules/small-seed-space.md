# RC5047: Small Seed Space in PRNG

- **Rule:** `RC5047`
- **Slug:** `small-seed-space`
- **CWE:** CWE-339
- **Severity:** warning
- **Precision:** low
- **Languages:** c, cpp, python, r

## What it reports

Seed derived from a narrow range: seed expression with % n (n < 2^32
literal), cast to short/uint16/char, or from sample(1:N,1) /
random.randint(0, N) with small literal N, used for a PRNG that then
generates secret-named values. Checked here: c, cpp, python, r.

## Reported

```
srand(getpid() % 1000);
```

## Not reported

```
getrandom(buf, 32, 0);
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC5047` in a comment on the line, or on the line above.

