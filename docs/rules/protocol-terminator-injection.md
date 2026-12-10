# RC4015: Improper Neutralization of Input Terminators

- **Rule:** `RC4015`
- **Slug:** `protocol-terminator-injection`
- **CWE:** CWE-147
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> raw SMTP/line-protocol writes without terminator
stuffing: writeLines() to socketConnection(), Python
smtplib.SMTP.data()/sendmail(msg) built by string concat, C
send()/write() of a socket buffer containing input; flags when no
gsub/replace of '^\.' (dot-stuffing) or NUL/EOF handling is present
Checked here: r, python.

## Reported

```
writeLines(c("DATA", input$body, "."), sock)
```

## Not reported

```
writeLines(c("DATA", gsub("(?m)^\\.", "..", input$body, perl = TRUE), "."), sock)
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4015` in a comment on the line, or on the line above.

