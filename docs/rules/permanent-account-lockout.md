# RC4155: Overly Restrictive Account Lockout Mechanism

- **Rule:** `RC4155`
- **Slug:** `permanent-account-lockout`
- **CWE:** CWE-645
- **Severity:** note
- **Precision:** low
- **Languages:** json, python

## What it reports

lockout set permanent or with very low threshold: Keycloak
permanentLockout true; django-axes AXES_FAILURE_LIMIT <= 3 with
AXES_COOLOFF_TIME None; pam_faillock deny<=3 without unlock_time; code
that sets locked = TRUE after N <= 3 failures with no unlock
time/expiry Checked here: json, python.

## Reported

```
{"permanentLockout": true, "failureFactor": 3}
```

## Not reported

```
{"permanentLockout": false, "failureFactor": 10}
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4155` in a comment on the line, or on the line above.

