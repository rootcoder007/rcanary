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
| CWE-377 | Insecure temporary file | C: `mktemp()`, `tmpnam()` | RC3006 |
| CWE-668 | Exposure of resource | `setwd()` in package code | RC2001 |
| CWE-710 | Coding standard | `library()`/`require()`, `attach()`, `<<-` in package code | RC2002-RC2004 |

Twelve distinct security CWEs across R and C/C++, four reliability CWEs.

## Planned, with the R surface named

| CWE | Class | R surface | Why it matters in R |
|---|---|---|---|
| CWE-22 | Zip-slip | `untar()`, `unzip()` on an attacker-supplied archive | archive entry names escape the target directory |
| CWE-295 | Improper certificate validation | `httr::config(ssl_verifypeer = 0)`, `curl::curl_fetch_memory(ssl_verifypeer = 0)` | disables TLS verification for every request |
| CWE-330 | Weak randomness | `sample()`, `runif()` used to build tokens, ids or salts | Mersenne-Twister is predictable |
| CWE-377 | Insecure temporary file (R surface) | `tempfile()` under a shared directory, `setwd("/tmp")` | the C surface is covered by RC3006; the R surface is not yet |
| CWE-732 | Incorrect permissions | `Sys.chmod(mode = "0777")` | world-writable files |
| CWE-79 | Cross-site scripting | `shiny::HTML()`, `htmltools::HTML()` on request data | reflected markup in Shiny apps |
| CWE-918 | Server-side request forgery | `httr`, `curl` with a URL from request data | internal network reachable from the app |
| CWE-1333 | ReDoS | `grepl()`, `gsub()` with a pattern from request data | catastrophic backtracking |
| CWE-601 | Open redirect | `shiny::tags$meta`, Plumber redirects with request data | phishing pivot |

## Out of scope

- CWE classes that need a type system or a memory model R does not have
  (CWE-119 buffer overflow in pure R, CWE-416 use-after-free). Those need the
  C/C++ extractor.
- Vulnerabilities that only exist in another package's code. Those are SCA.
- Business-logic flaws. No static analyser finds those.

## The rule

A rule is added only with (a) a CWE, (b) a source-to-sink model that names the
R functions, (c) a positive fixture, (d) a negative fixture and a sanitizer
case, and (e) a line in this table. A rule without a fixture is removed, not
documented.