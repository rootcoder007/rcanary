# RC4146: Unverified Password Change

- **Rule:** `RC4146`
- **Slug:** `password-change-no-old-password`
- **CWE:** CWE-620
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

handler or function writing a password column (SQL UPDATE ... SET
password/password_hash via dbExecute/execute/query; ORM
set_password()/user.password =) whose inputs never reference an
old/current password, re-authentication check or reset token Checked
here: r, python.

## Reported

```
dbExecute(con, "UPDATE users SET pw_hash = ? WHERE id = ?", list(h(new_pw), uid))
```

## Not reported

```
stopifnot(sodium::password_verify(stored, old_pw)); dbExecute(con, "UPDATE users SET pw_hash = ? WHERE id = ?", list(h(new_pw), uid))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4146` in a comment on the line, or on the line above.

