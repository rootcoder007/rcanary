# RC1008: Untrusted code is compiled at run time

- **Rule:** `RC1008`
- **Slug:** `dynamic-cpp-compilation`
- **CWE:** CWE-94
- **Severity:** error
- **Precision:** high

## What it reports

A value derived from an untrusted source is passed to Rcpp::sourceCpp(), Rcpp::cppFunction(), Rcpp::evalCpp() or inline::cfunction(), which compiles and runs arbitrary C++.

## Suppress it

```r
# rcanary: ignore RC1008
...
```

```r
... # rcanary: ignore
```

Prefer a sanitizer or a validation call over a suppression.

