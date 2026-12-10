# RC7031: Command Shell in Externally Accessible Directory

- **Rule:** `RC7031`
- **Slug:** `shell-in-web-root`
- **CWE:** CWE-553
- **Severity:** error
- **Precision:** medium
- **Languages:** repo, php

## What it reports

Executable scripts or web shells (*.sh, *.pl, *.cgi, *.php containing
system/exec/passthru/shell_exec on request data, cmd.exe/bash copies)
under cgi-bin/, www/, public/, static/, inst/www/. Checked here: repo,
php.

## Reported

```
echo hi
```

## Suppress it

Put `rcanary: ignore RC7031` in a comment on the line, or on the line above.

