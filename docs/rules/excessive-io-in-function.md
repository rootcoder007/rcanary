# RC4223: Invokable Control Element with Excessive File or Data Access Operations

- **Rule:** `RC4223`
- **Slug:** `excessive-io-in-function`
- **CWE:** CWE-1084
- **Severity:** note
- **Precision:** medium
- **Languages:** r

## What it reports

function containing more than 7 calls from the data/file I/O table
(dbGetQuery, dbExecute, readRDS, saveRDS, read.csv, writeLines, fopen,
fread, open(), executeQuery) Checked here: r.

## Reported

```
load_all <- function() { a <- readRDS(p1); b <- read.csv(p2); c <- readRDS(p3); d <- read.csv(p4); e <- readLines(p5); f <- readRDS(p6); g <- read.csv(p7); h <- readLines(p8); list(a, b, c, d, e, f, g, h) }
```

## Not reported

```
load_all <- function(paths) lapply(paths, readRDS)
```

## Suppress it

Put `rcanary: ignore RC4223` in a comment on the line, or on the line above.

