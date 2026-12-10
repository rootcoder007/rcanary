# RC7706: Reliance on Runtime Component in Generated Code

- **Rule:** `RC7706`
- **Slug:** `generated-code-runtime-undeclared`
- **CWE:** CWE-1101
- **Severity:** warning
- **Precision:** high
- **Languages:** repo

## What it reports

generated files (RcppExports.cpp, cpp11 generated,
*.pb.cc/*.pb.go/_pb2.py, ANTLR, SWIG wrap) whose runtime library is
not declared: DESCRIPTION LinkingTo/Imports lacks Rcpp/cpp11; go.mod
lacks google.golang.org/protobuf; requirements lacks protobuf Checked
here: repo.

## Reported

```
==> src/RcppExports.cpp <==
#include <Rcpp.h>
==> DESCRIPTION <==
Package: demo
Imports: stats
```

## Not reported

```
==> src/RcppExports.cpp <==
#include <Rcpp.h>
==> DESCRIPTION <==
Package: demo
LinkingTo: Rcpp
Imports: Rcpp
```

## Suppress it

Put `rcanary: ignore RC7706` in a comment on the line, or on the line above.

