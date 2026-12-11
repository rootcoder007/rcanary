# RC6809: Incorrect Control Flow Scoping

- **Rule:** `RC6809`
- **Slug:** `longjmp-over-cpp-destructors`
- **CWE:** CWE-705
- **Severity:** error
- **Precision:** high
- **Languages:** cpp

## What it reports

R error longjmp across C++ frames:
Rf_error/error/Rf_errorcall/Rf_warningcall(with
warn=2)/R_CheckUserInterrupt/allocVector (can longjmp) called in .cpp
functions while objects with non-trivial destructors (std::vector,
std::string, unique_ptr, locks) are in scope and not inside Rcpp/cpp11
unwind protection (R_UnwindProtect, BEGIN_CPP11); C setjmp/longjmp
skipping cleanup Checked here: cpp.

## Reported

```
void f(int n) { std::vector<double> v(n); if (n < 1) Rf_error("bad n"); }
```

## Not reported

```
void f(int n) { if (n < 1) Rf_error("bad n"); std::vector<double> v(n); }
```

## Suppress it

Put `rkanary: ignore RC6809` in a comment on the line, or on the line above.

