# RC4109: Active Debug Code

- **Rule:** `RC4109`
- **Slug:** `active-debug-code`
- **CWE:** CWE-489
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python, javascript, typescript

## What it reports

R: browser(), debug(), debugonce(), trace(), options(error = recover),
plumber pr_set_debug(TRUE)/pr_run(debug = TRUE) in package or app
code. Python: pdb.set_trace(), breakpoint(), app.run(debug=True),
DEBUG = True in settings. JS: debugger; statement. PHP: phpinfo(),
ini_set('display_errors', 1). Checked here: r, python, javascript,
typescript.

## Reported

```
fit <- function(x) { browser(); lm(x) }
```

## Not reported

```
fit <- function(x) lm(x)
```

## Suppress it

Put `rkanary: ignore RC4109` in a comment on the line, or on the line above.

