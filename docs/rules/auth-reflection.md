# RC6007: Reflection Attack in an Authentication Protocol

- **Rule:** `RC6007`
- **Slug:** `auth-reflection`
- **CWE:** CWE-301
- **Severity:** warning
- **Precision:** low
- **Languages:** javascript, typescript, python

## What it reports

Challenge-response where the server answers a client-supplied challenge
with the same key/HMAC it later accepts: handler that computes
hmac(key, request.challenge) and returns it, in a codebase where
verify uses hmac(key, challenge) with the same key and no
role/direction label in the MAC input. Checked here: javascript,
typescript, python.

## Reported

```
return hmac(key, req.challenge)
```

## Not reported

```
return hmac(serverKey, serverChallenge)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6007` in a comment on the line, or on the line above.

