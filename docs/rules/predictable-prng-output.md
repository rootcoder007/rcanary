# RC6012: Predictable Exact Value from Previous Values

- **Rule:** `RC6012`
- **Slug:** `predictable-prng-output`
- **CWE:** CWE-342
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, javascript, typescript, java, go, c, cpp

## What it reports

Security tokens from PRNGs whose state is recoverable from outputs:
Python random.* / JS Math.random / Java java.util.Random / Go
math/rand / R sample/runif / C rand, LCG implementations (x = (a*x +
c) % m) assigned to token/session/nonce/reset names. Checked here:
python, javascript, typescript, java, go, c, cpp.

## Reported

```
token = ''.join(random.choice(ascii_letters) for _ in range(32))
```

## Not reported

```
token = secrets.token_urlsafe(32)
```

## Suppress it

Put `rcanary: ignore RC6012` in a comment on the line, or on the line above.

