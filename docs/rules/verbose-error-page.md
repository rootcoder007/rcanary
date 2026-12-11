# RC4169: Missing Custom Error Page

- **Rule:** `RC4169`
- **Slug:** `verbose-error-page`
- **CWE:** CWE-756
- **Severity:** warning
- **Precision:** high
- **Languages:** r, python

## What it reports

verbose error output to clients: options(shiny.sanitize.errors =
FALSE), plumber pr_set_debug(TRUE)/options(plumber.debug = TRUE) in
deployed code, Flask DEBUG=True/app.run(debug=True), Django DEBUG =
True, Express without error middleware in production, PHP
display_errors=On, web.xml without <error-page>, nginx/Apache without
error_page/ErrorDocument Checked here: r, python.

## Reported

```
plumber::pr_set_debug(pr, TRUE)
```

## Not reported

```
plumber::pr_set_debug(pr, FALSE)
```

## Suppress it

Put `rkanary: ignore RC4169` in a comment on the line, or on the line above.

