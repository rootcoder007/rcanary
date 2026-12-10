# RC6017: Cross-Site Request Forgery

- **Rule:** `RC6017`
- **Slug:** `csrf-disabled`
- **CWE:** CWE-352
- **Severity:** error
- **Precision:** medium
- **Languages:** java, python, ruby, php

## What it reports

CSRF protection disabled or absent: Django @csrf_exempt or
CsrfViewMiddleware removed from MIDDLEWARE; Flask app with session
login and POST routes but no CSRFProtect/FlaskForm; Spring
http.csrf().disable() / csrf(c -> c.disable()); Rails
skip_before_action :verify_authenticity_token or protect_from_forgery
missing in ApplicationController; Express app with cookie session
(express-session/cookie-session) and state-changing routes but no
csurf/lusca/csrf-csrf and no SameSite=strict cookie; Laravel
VerifyCsrfToken $except = ['*']; Go gorilla/csrf absent with cookie
auth; plumber POST endpoints reading cookie auth with no token filter
Checked here: java, python, ruby, php.

## Reported

```
http.csrf().disable();
```

## Not reported

```
http.csrf(Customizer.withDefaults());
```

## Suppress it

Put `rcanary: ignore RC6017` in a comment on the line, or on the line above.

