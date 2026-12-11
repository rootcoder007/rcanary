# RC4101: Use of Externally-Controlled Input to Select Classes or Code

- **Rule:** `RC4101`
- **Slug:** `tainted-function-lookup`
- **CWE:** CWE-470
- **Severity:** error
- **Precision:** high
- **Languages:** r

## What it reports

Taint (request objects, commandArgs, Sys.getenv, readline) -> function
or class selection:
get()/get0()/mget()/match.fun()/do.call(what=)/getExportedValue()/getFromNamespace()/methods::new(Class=)/methods::getMethod()/R6
generator lookup via env[[x]]$new; sanitized by match.arg() or %in%
allow-list Checked here: r.

## Reported

```
do.call(req$args$fn, list(x))
```

## Not reported

```
do.call(match.arg(req$args$fn, c("mean", "median")), list(x))
```

## Suppress it

Put `rkanary: ignore RC4101` in a comment on the line, or on the line above.

