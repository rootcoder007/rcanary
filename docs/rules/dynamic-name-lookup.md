# RC4020: Improper Neutralization of Variable Name Delimiters

- **Rule:** `RC4020`
- **Slug:** `dynamic-name-lookup`
- **CWE:** CWE-154
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

Shell $VAR expansion: existing RC1001 (untrusted ->
system/system2/shell/pipe without shQuote). R analogue: untrusted
source -> get()/mget()/exists()/match.fun()/do.call() arg 1 selects
arbitrary variables or functions; new sink kind 'name' Checked here:
r.

## Reported

```
do.call(input$fn, list(x))
```

## Not reported

```
do.call(match.arg(input$fn, c("mean", "median")), list(x))
```

## Suppress it

Put `rkanary: ignore RC4020` in a comment on the line, or on the line above.

