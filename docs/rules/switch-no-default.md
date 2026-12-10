# RC4055: Improper Handling of Undefined Values

- **Rule:** `RC4055`
- **Slug:** `switch-no-default`
- **CWE:** CWE-232
- **Severity:** note
- **Precision:** medium
- **Languages:** r, python

## What it reports

switch() whose selector is tainted (input$, req$ ...) with no unnamed
default branch (R returns invisible NULL), C/C++ switch over an
input-derived value with no default label, Python
dict[request.args[...]] lookup without .get/KeyError handling Checked
here: r, python.

## Reported

```
f <- switch(input$method, mean = mean, median = median)
```

## Not reported

```
f <- switch(input$method, mean = mean, median = median, stop("unknown method"))
```

## Suppress it

Put `rcanary: ignore RC4055` in a comment on the line, or on the line above.

