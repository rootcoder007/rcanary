# RC4127: Insertion of Sensitive Information into Log File

- **Rule:** `RC4127`
- **Slug:** `secret-in-log`
- **CWE:** CWE-532, CWE-1295
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, c, cpp, javascript, typescript, java

## What it reports

Logging sinks (message, cat, print, warning, stop text, logger::log_*,
futile.logger flog.*, lgr, sink(); Python logging.*, print; C
Rprintf/REprintf/fprintf(stderr); JS console.*) whose arguments
include a secret-named variable,
Sys.getenv("*KEY*|*TOKEN*|*SECRET*|*PASSWORD*"), keyring::key_get(),
or httr request objects with auth headers. Checked here: r, python, c,
cpp, javascript, typescript, java.

## Reported

```
message("using key ", api_key)
```

## Not reported

```
message("using key from API_KEY")
```

## Suppress it

Put `rcanary: ignore RC4127` in a comment on the line, or on the line above.

