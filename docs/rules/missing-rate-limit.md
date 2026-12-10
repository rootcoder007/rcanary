# RC4186: Improper Control of Interaction Frequency

- **Rule:** `RC4186`
- **Slug:** `missing-rate-limit`
- **CWE:** CWE-799
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, nginx

## What it reports

aggregate: login/OTP/reset/redeem endpoints (plumber #* @post,
Flask/Express routes) with no throttle filter/middleware (rate
limiter, attempt counter) and no nginx limit_req for the location
Checked here: r, python, nginx.

## Reported

```
#* @post /login
function(user, pw) check(user, pw)
```

## Not reported

```
#* @filter ratelimit
function(req) { throttle(req); plumber::forward() }
#* @post /login
function(user, pw) check(user, pw)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4186` in a comment on the line, or on the line above.

