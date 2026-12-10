# RC4197: Improper Control of Dynamically-Identified Variables

- **Rule:** `RC4197`
- **Slug:** `tainted-variable-name`
- **CWE:** CWE-914
- **Severity:** error
- **Precision:** high
- **Languages:** r, php, python

## What it reports

variable name from tainted data:
assign()/get()/exists()/mget()/rm(list=) or env[[name]]<- with tainted
name; list2env(tainted, envir=globalenv()/environment()); PHP
extract($_GET)/$$var; Python globals()[x]=/setattr with tainted name
Checked here: r, php, python.

## Reported

```
assign(input$var, input$value, envir = globalenv())
```

## Not reported

```
settings[[match.arg(input$var, names(settings))]] <- input$value
```

## Suppress it

Put `rcanary: ignore RC4197` in a comment on the line, or on the line above.

