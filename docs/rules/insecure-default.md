# RC4240: Initialization of a Resource with an Insecure Default

- **Rule:** `RC4240`
- **Slug:** `insecure-default`
- **CWE:** CWE-1188
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

insecure defaults in code/config: function formals or config keys
defaulting to host = "0.0.0.0", password/token = non-empty literal,
debug = TRUE, auth = FALSE, ssl/verify = FALSE; Dockerfile ENV
*PASSWORD*=literal; shiny::runApp/plumber pr_run/httpuv with host
0.0.0.0 default Checked here: r, python.

## Reported

```
serve <- function(host = "0.0.0.0", password = "changeme") NULL
```

## Not reported

```
serve <- function(host = "127.0.0.1", password = Sys.getenv("APP_PASSWORD")) NULL
```

## Suppress it

Put `rcanary: ignore RC4240` in a comment on the line, or on the line above.

