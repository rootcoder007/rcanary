# RC6034: Improper Session Invalidation after Authentication Credential Change

- **Rule:** `RC6034`
- **Slug:** `credential-change-no-session-revoke`
- **CWE:** CWE-1466
- **Severity:** warning
- **Precision:** low
- **Languages:** python

## What it reports

Handler for password/email/credential change (route or function name
matches change_password|reset_password|update_email) that does not
regenerate or revoke sessions/tokens (session.regenerate,
update_session_auth_hash, session_regenerate_id, token revocation
call). Checked here: python.

## Reported

```
user.set_password(p); user.save()
```

## Not reported

```
user.set_password(p); user.save(); update_session_auth_hash(request, user)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6034` in a comment on the line, or on the line above.

