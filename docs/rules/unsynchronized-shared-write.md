# RC5085: Unsynchronized Access to Shared Data in a Multithreaded Context

- **Rule:** `RC5085`
- **Slug:** `unsynchronized-shared-write`
- **CWE:** CWE-567, CWE-820
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: inside #pragma omp parallel regions or RcppParallel
Worker::operator(), writes to static/global variables without
atomic/critical/mutex, and any R API call (Rf_*, PROTECT, Rprintf,
R_CheckUserInterrupt, Rcpp vector allocation, REAL()/INTEGER() on new
objects) since R is single-threaded. Java: non-final static field
written in Runnable.run/thread code outside synchronized. Checked
here: c, cpp.

## Reported

```
#pragma omp parallel for
for (i = 0; i < n; i++) total += x[i];
```

## Not reported

```
#pragma omp parallel for reduction(+:total)
for (i = 0; i < n; i++) total += x[i];
```

## Suppress it

Put `rkanary: ignore RC5085` in a comment on the line, or on the line above.

