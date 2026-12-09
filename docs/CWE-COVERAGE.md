# CWE coverage

rcanary is a SAST tool: it detects weakness **classes** (CWEs) by following data
from a source to a sink. It does not and cannot detect every CVE. A CVE is a
single instance in a single version of a single product; the same defect pattern
appears in thousands of CVEs. Detecting the pattern is what a static analyser
does, and the pattern is what this ledger tracks.

Known CVEs in *dependencies* are a different problem: that is software
composition analysis (SCA), not SAST. See the SCA unit in `dev/WORK-UNITS.md`.

## Covered

| CWE | Class | R surface | Rule |
|---|---|---|---|
| CWE-78 | OS command injection | `system()`, `system2()`, `shell()`, `pipe()` | RC1001 |
| CWE-95 | Eval injection | `eval()`, `evalq()`, `eval(parse())` | RC1002 |
| CWE-89 | SQL injection | `DBI::dbGetQuery()` and friends | RC1003 |
| CWE-22 | Path traversal | `read.csv()`, `source()`, `unlink()`, `download.file()` | RC1004 |
| CWE-502 | Unsafe deserialization | `readRDS()`, `load()`, `unserialize()` | RC1005 |
| CWE-798 | Hardcoded credentials | literals assigned to password/token/api_key | RC1006 |
| CWE-327 | Broken crypto | MD5, SHA-1, CRC32 | RC1007 |
| CWE-94 | Code injection | `Rcpp::sourceCpp()`, `cppFunction()`, `evalCpp()`, `inline::cfunction()` | RC1008 |
| CWE-242 | Dangerous function | C: `gets()` | RC3001 |
| CWE-120 | Buffer copy without size check | C: `strcpy()`, `strcat()`, `sprintf()` into a fixed buffer | RC3002, RC3003 |
| CWE-134 | Uncontrolled format string | C: `printf()`, `Rprintf()`, `fprintf()` with a non-literal format | RC3004 |
| CWE-78 | OS command injection | C: `system()`, `popen()` with a non-literal command | RC3005 |
| CWE-377 | Insecure temporary file | C: `mktemp()`, `tmpnam()`; R: `tempfile(tmpdir = "/tmp")` | RC3006, RC1012 |
| CWE-22 | Zip-slip | `untar()`, `unzip()` on a tainted archive path | RC1009 |
| CWE-295 | Improper certificate validation | `ssl_verifypeer = 0`, `ssl_verifyhost = 0` | RC1010 |
| CWE-330 | Weak randomness | `sample()`, `runif()`, `rnorm()` building a secret | RC1011 |
| CWE-732 | Incorrect permissions | `Sys.chmod(mode = "0777")` | RC1013 |
| CWE-79 | Cross-site scripting | `shiny::HTML()`, `htmltools::HTML()` on request data | RC1014 |
| CWE-918 | Server-side request forgery | `httr`/`curl` URL from request data | RC1015 |
| CWE-1333 | ReDoS | `grepl()`/`gsub()` pattern from request data | RC1016 |
| CWE-668 | Exposure of resource | `setwd()` in package code | RC2001 |
| CWE-710 | Coding standard | `library()`/`require()`, `attach()`, `<<-` in package code | RC2002-RC2004 |

Eighteen distinct security CWEs across R and C/C++, three reliability CWEs.

## Planned

| CWE | Class | Surface | Why it matters |
|---|---|---|---|
| CWE-601 | Open redirect | Shiny and Plumber redirects built from request data | phishing pivot |
| CWE-119 | Buffer overflow | C/C++ with types and array bounds; the current lexer cannot size a buffer | needs a typed extractor |
| CWE-416 | Use after free | C/C++ lifetime analysis | needs a compiler front end |

## Out of scope

- Vulnerabilities that only exist in another package's code. Those are SCA.
- Business-logic flaws. No static analyser finds those.

## The rule

A rule is added only with (a) a CWE, (b) a source-to-sink model that names the
R functions, (c) a positive fixture, (d) a negative fixture and a sanitizer
case, and (e) a line in this table. A rule without a fixture is removed, not
documented.
