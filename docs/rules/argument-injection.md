# RC4603: Improper Neutralization of Argument Delimiters in a Command

- **Rule:** `RC4603`
- **Slug:** `argument-injection`
- **CWE:** CWE-88
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp

## What it reports

R taint -> system2(args=), processx::run(args=), sys::exec_wait(args=)
where the tainted element is not preceded by a literal '--' in the
same c(); shQuote() does NOT clear this kind; C: execv/execvp argv
built from non-literal strings without "--" Checked here: r, c, cpp.

## Reported

```
system2('git', c('clone', shQuote(input$url)))
```

## Not reported

```
system2('git', c('clone', '--', shQuote(input$url)))
```

## Suppress it

Put `rcanary: ignore RC4603` in a comment on the line, or on the line above.

