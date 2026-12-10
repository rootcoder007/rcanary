# RC4111: Exposure of Sensitive System Information to an Unauthorized Control Sphere

- **Rule:** `RC4111`
- **Slug:** `system-info-exposure`
- **CWE:** CWE-497
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, php

## What it reports

Taint: sources Sys.info(), sessionInfo(), Sys.getenv() with no args,
R.version, .libPaths(), Sys.which(), system(..., intern=TRUE) -> sinks
Shiny render*/output$, plumber handler return value, httpuv response
body. Python: platform.*, os.environ -> Flask/Django response. PHP:
phpinfo(), php_uname() echoed. Checked here: r, python, php.

## Reported

```
output$info <- renderPrint(sessionInfo())
```

## Not reported

```
output$info <- renderPrint(packageVersion("app"))
```

## Suppress it

Put `rcanary: ignore RC4111` in a comment on the line, or on the line above.

