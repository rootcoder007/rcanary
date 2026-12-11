# RC1008: Untrusted code is compiled at run time

- **Rule:** `RC1008`
- **Slug:** `dynamic-cpp-compilation`
- **CWE:** CWE-94
- **Severity:** error
- **Precision:** high
- **Languages:** r

## What it reports

A value derived from an untrusted source is passed to
Rcpp::sourceCpp(), Rcpp::cppFunction(), Rcpp::evalCpp() or
inline::cfunction(), which compiles and runs arbitrary C++.

## Reported

```
Rcpp::cppFunction(readline())
```

## Not reported

```
Rcpp::cppFunction("int one() { return 1; }")
```

## Suppress it

Put `rkanary: ignore RC1008` in a comment on the line, or on the line above.

