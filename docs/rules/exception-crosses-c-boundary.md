# RC5030: Uncaught Exception

- **Rule:** `RC5030`
- **Slug:** `exception-crosses-c-boundary`
- **CWE:** CWE-248
- **Severity:** error
- **Precision:** medium
- **Languages:** cpp

## What it reports

C++ lexer: `throw` (or a call into an Rcpp/std API) inside a function
declared extern "C" / registered via R_CallMethodDef whose body has no
try { ... } catch and no BEGIN_RCPP/END_RCPP wrapper. An exception
crossing the .Call boundary aborts R. Checked here: cpp.

## Reported

```
extern "C" SEXP f(SEXP x) { if (!x) throw std::runtime_error("x"); return x; }
```

## Not reported

```
extern "C" SEXP f(SEXP x) { BEGIN_RCPP if (!x) throw std::runtime_error("x"); END_RCPP }
```

## Suppress it

Put `rkanary: ignore RC5030` in a comment on the line, or on the line above.

