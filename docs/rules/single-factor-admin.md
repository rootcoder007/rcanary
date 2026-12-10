# RC6010: Use of Single-factor Authentication

- **Rule:** `RC6010`
- **Slug:** `single-factor-admin`
- **CWE:** CWE-308
- **Severity:** note
- **Precision:** low
- **Languages:** python, javascript, typescript

## What it reports

Admin/privileged login flow without any MFA library or config in the
project (pyotp, django-otp, speakeasy, otplib, webauthn, totp,
Keycloak OTP policy) when the app has an admin role. Checked here:
python, javascript, typescript.

## Reported

```
@app.route("/admin/login")
def admin_login(): return check_password()
```

## Not reported

```
@app.route("/admin/login")
def admin_login(): return check_password() and pyotp.TOTP(seed).verify(code)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6010` in a comment on the line, or on the line above.

