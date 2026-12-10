# RC4016: Improper Neutralization of Input Leaders

- **Rule:** `RC4016`
- **Slug:** `argv-option-injection`
- **CWE:** CWE-148
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> element of an argv vector (system2 args,
processx::run args, Python subprocess.run([...]), Go
exec.Command(name, args...), Node child_process.execFile/spawn args,
shell "$1") with no preceding "--" end-of-options argument and no
check that the value does not start with '-' Checked here: r, python,
javascript, typescript.

## Reported

```
processx::run("git", c("clone", input$url))
```

## Not reported

```
processx::run("git", c("clone", "--", input$url))
```

## Suppress it

Put `rcanary: ignore RC4016` in a comment on the line, or on the line above.

