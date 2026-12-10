# RC6033: Improper Session Invalidation after User Logout

- **Rule:** `RC6033`
- **Slug:** `logout-no-session-invalidate`
- **CWE:** CWE-1465
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, javascript, typescript

## What it reports

Route handler matching /logout|signout whose body contains no session
invalidation call (req.session.destroy, session.clear/flush,
session_destroy, HttpSession.invalidate, R cookie clearing
res$removeCookie/expired Set-Cookie). Checked here: python,
javascript, typescript.

## Reported

```
@app.route("/logout")
def lo(): return redirect("/")
```

## Not reported

```
@app.route("/logout")
def lo():
    session.clear()
    return redirect("/")
```

## Suppress it

Put `rcanary: ignore RC6033` in a comment on the line, or on the line above.

