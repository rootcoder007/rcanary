# RC5052: Race Condition within a Thread

- **Rule:** `RC5052`
- **Slug:** `r-api-in-thread`
- **CWE:** CWE-366
- **Severity:** error
- **Precision:** medium
- **Languages:** c, cpp

## What it reports

C/C++: inside a #pragma omp parallel/for region, an RcppParallel Worker
operator(), or a std::thread/pthread_create start routine, any call to
the R API (Rf_*, PROTECT, SET_*, REAL/INTEGER on new objects, Rprintf,
R_CheckUserInterrupt, Rcpp:: constructors, Rcpp::stop) Checked here:
c, cpp.

## Reported

```
#pragma omp parallel for
for (i = 0; i < n; i++) SET_VECTOR_ELT(out, i, Rf_ScalarReal(x[i]));
```

## Not reported

```
#pragma omp parallel for
for (i = 0; i < n; i++) y[i] = x[i] * 2;
```

## Suppress it

Put `rcanary: ignore RC5052` in a comment on the line, or on the line above.

