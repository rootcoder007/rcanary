# RC4011: Improper Output Neutralization for Logs

- **Rule:** `RC4011`
- **Slug:** `log-injection`
- **CWE:** CWE-117, CWE-143
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

request data (input$, req$, session$) ->
logger::log_*/futile.logger::flog.*/lgr $info etc.,
message()/warning() and cat(file=) to a *.log path; clear by
encodeString() or gsub('[\r\n]','',x) Checked here: r, python,
javascript, typescript.

## Reported

```
logger::log_info('login {req$args$user}')
```

## Not reported

```
logger::log_info('login {encodeString(req$args$user)}')
```

## Suppress it

Put `rkanary: ignore RC4011` in a comment on the line, or on the line above.

