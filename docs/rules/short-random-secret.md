# RC4078: Small Space of Random Values

- **Rule:** `RC4078`
- **Slug:** `short-random-secret`
- **CWE:** CWE-334
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

Secret-named variable built from
openssl::rand_bytes(n)/sodium::random(n) with literal n < 16, or from
sample(x, size = n) with literal n < 16 (overlaps RC1011). Checked
here: r.

## Reported

```
token <- openssl::rand_bytes(4)
```

## Not reported

```
token <- openssl::rand_bytes(32)
```

## Suppress it

Put `rcanary: ignore RC4078` in a comment on the line, or on the line above.

