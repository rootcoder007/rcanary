# RC4122: Weak Password Requirements

- **Rule:** `RC4122`
- **Slug:** `weak-password-policy`
- **CWE:** CWE-521
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, html

## What it reports

Password-acceptance checks with a length floor below 8 (nchar(pw) >= n,
len(pw) < n, pw.length < n with n < 8), HTML <input type="password"
minlength="n"> with n < 8, Django AUTH_PASSWORD_VALIDATORS = [] or
MinimumLengthValidator min_length < 8; shinymanager/sodium sign-up
code without any length check. Checked here: r, python, javascript,
typescript, html.

## Reported

```
if (nchar(input$pw) < 4) stop("too short")
```

## Not reported

```
if (nchar(input$pw) < 12) stop("too short")
```

## Suppress it

Put `rkanary: ignore RC4122` in a comment on the line, or on the line above.

