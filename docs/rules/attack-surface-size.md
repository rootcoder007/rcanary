# RC4238: Excessive Attack Surface

- **Rule:** `RC4238`
- **Slug:** `attack-surface-size`
- **CWE:** CWE-1125
- **Severity:** note
- **Precision:** low
- **Languages:** r, dockerfile

## What it reports

count entry points: exported functions taking paths/URLs/code, plumber
endpoints, shiny inputs, .Call/R_RegisterCCallable symbols, listening
sockets (serverSocket, httpuv::startServer, bind()), Dockerfile EXPOSE
ports; report total and flag above configured max Checked here: r,
dockerfile.

## Reported

```
#* @get /a1
f <- function() 1
#* @get /a2
f <- function() 1
#* @get /a3
f <- function() 1
#* @get /a4
f <- function() 1
#* @get /a5
f <- function() 1
#* @get /a6
f <- function() 1
#* @get /a7
f <- function() 1
#* @get /a8
f <- function() 1
#* @get /a9
f <- function() 1
#* @get /a10
f <- function() 1
#* @get /a11
f <- function() 1
#* @get /a12
f <- function() 1
#* @get /a13
f <- function() 1
#* @get /a14
f <- function() 1
#* @get /a15
f <- function() 1
#* @get /a16
f <- function() 1
#* @get /a17
f <- function() 1
#* @get /a18
f <- function() 1
#* @get /a19
f <- function() 1
#* @get /a20
f <- function() 1
#* @get /a21
f <- function() 1
#* @get /a22
f <- function() 1
#* @get /a23
f <- function() 1
#* @get /a24
f <- function() 1
#* @get /a25
f <- function() 1
#* @get /a26
f <- function() 1
#* @get /a27
f <- function() 1
#* @get /a28
f <- function() 1
#* @get /a29
f <- function() 1
#* @get /a30
f <- function() 1
#* @get /a31
f <- function() 1
```

## Not reported

```
#* @get /health
f <- function() "ok"
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4238` in a comment on the line, or on the line above.

