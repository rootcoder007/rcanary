# RC4178: Logging of Excessive Data

- **Rule:** `RC4178`
- **Slug:** `log-bulk-request`
- **CWE:** CWE-779
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

log/print call (message, cat, print, str, logger::log_*, futile.logger,
Rprintf, logging.*, console.log) whose argument is a whole
request/session object (req, req$body, req$postBody, input,
reactiveValuesToList(input), request.json) or a serialised dump of it
Checked here: r, python, javascript, typescript.

## Reported

```
logger::log_info(jsonlite::toJSON(req$body))
```

## Not reported

```
logger::log_info("request for {req$PATH_INFO}")
```

## Suppress it

Put `rcanary: ignore RC4178` in a comment on the line, or on the line above.

