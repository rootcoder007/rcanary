# RC4193: Improper Enforcement of Behavioral Workflow

- **Rule:** `RC4193`
- **Slug:** `workflow-step-not-enforced`
- **CWE:** CWE-841
- **Severity:** note
- **Precision:** low
- **Languages:** r

## What it reports

multi-step routes (/checkout/confirm, /reset/complete, step2) whose
handler does not read the session/state value written by the previous
step's handler Checked here: r.

## Reported

```
#* @post /reset/complete
function(req) set_password(req$body$user, req$body$pw)
```

## Not reported

```
#* @post /reset/complete
function(req) { stopifnot(valid_reset_token(req$body$token)); set_password(token_user(req$body$token), req$body$pw) }
```

## Suppress it

Put `rcanary: ignore RC4193` in a comment on the line, or on the line above.

