# RC4004: Windows Shortcut Following (.LNK)

- **Rule:** `RC4004`
- **Slug:** `tainted-shell-open`
- **CWE:** CWE-64
- **Severity:** warning
- **Precision:** low
- **Languages:** r, c, cpp

## What it reports

taint -> shortcut-resolving opens: R shell.exec()/utils::browseURL() on
a path, C/C++ ShellExecute*/IShellLink::Resolve, C#
Process.Start(path) with UseShellExecute, PowerShell
Invoke-Item/Start-Process on tainted path Checked here: r, c, cpp.

## Reported

```
shell.exec(file.path(dir, input$f))
```

## Not reported

```
shell.exec(file.path(dir, "report.html"))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4004` in a comment on the line, or on the line above.

