# RC4173: Allocation of Resources Without Limits or Throttling

- **Rule:** `RC4173`
- **Slug:** `unbounded-allocation`
- **CWE:** CWE-770
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, c, cpp, nginx

## What it reports

taint from request/commandArgs/readBin header into size or count of
allocation or loop:
numeric()/character()/raw()/vector(length=)/matrix()/rep()/replicate()
in R, malloc/calloc/allocVector/R_alloc in C, with no
min()/upper-bound comparison on the path; nginx without
client_max_body_size Checked here: r, c, cpp, nginx.

## Reported

```
x <- numeric(as.integer(req$args$n))
```

## Not reported

```
x <- numeric(100)
```

## Suppress it

Put `rkanary: ignore RC4173` in a comment on the line, or on the line above.

