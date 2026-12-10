# RC4128: Exposure of Information Through Shell Error Message

- **Rule:** `RC4128`
- **Slug:** `shell-error-to-client`
- **CWE:** CWE-535
- **Severity:** warning
- **Precision:** low
- **Languages:** r, php

## What it reports

Taint: output of shell calls capturing stderr (system2(stdout = TRUE,
stderr = TRUE), system(intern = TRUE) with 2>&1,
processx::run()$stderr, subprocess stderr, PHP shell_exec) -> HTTP
response sinks (Shiny render*, plumber return, Flask return, PHP
echo). Checked here: r, php.

## Reported

```
output$log <- renderText(system2("convert", args, stdout = TRUE, stderr = TRUE))
```

## Not reported

```
output$log <- renderText(if (status == 0) "done" else "conversion failed")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4128` in a comment on the line, or on the line above.

