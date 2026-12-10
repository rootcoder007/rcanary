# RC6006: Authentication Bypass by Capture-replay

- **Rule:** `RC6006`
- **Slug:** `replayable-auth`
- **CWE:** CWE-294
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript, python

## What it reports

Token/signature verification calls without freshness: jwt.decode(...,
options={'verify_exp': False}) or JWT verify with ignoreExpiration:
true; HMAC verify of a message whose fields contain no
timestamp/nonce/jti check in the handler. Checked here: javascript,
typescript, python.

## Reported

```
jwt.verify(t, k, { ignoreExpiration: true })
```

## Not reported

```
jwt.verify(t, k)
```

## Suppress it

Put `rcanary: ignore RC6006` in a comment on the line, or on the line above.

