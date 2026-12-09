# SPDX-License-Identifier: LicenseRef-Proprietary

#' Rule catalogue
#'
#' The rules RCanary applies, their CWE mapping and their default severity.
#' Rule identifiers are stable: suppressions name them, so they do not change
#' between releases.
#'
#' @return A data frame with one row per rule.
#' @examples
#' rules <- rcanary_rules()
#' rules[rules$level == "error", c("id", "slug", "cwe")]
#' @export
rcanary_rules <- function() {
  data.frame(
    id = c(
      "RC1001", "RC1002", "RC1003", "RC1004", "RC1005",
      "RC1006", "RC1007", "RC1008", "RC2001", "RC2002", "RC2003", "RC2004",
      "RC3001", "RC3002", "RC3003", "RC3004", "RC3005", "RC3006",
      "RC1009", "RC1010", "RC1011", "RC1012", "RC1013", "RC1014", "RC1015",
      "RC1016"
    ),
    slug = c(
      "command-injection", "eval-injection", "sql-injection",
      "path-traversal", "unsafe-deserialization", "hardcoded-secret",
      "weak-hash", "dynamic-cpp-compilation", "setwd-in-package",
      "library-in-package", "attach-in-package", "superassignment",
      "gets", "unbounded-copy", "unbounded-sprintf", "format-string",
      "c-command-injection", "predictable-temp-name",
      "zip-slip", "tls-verification-off", "weak-rng", "insecure-tempfile",
      "world-writable", "shiny-xss", "ssrf", "redos"
    ),
    title = c(
      "Untrusted input reaches a shell command",
      "Untrusted input is evaluated as R code",
      "Untrusted input is interpolated into SQL",
      "Untrusted input is used as a file path",
      "Untrusted input is deserialized",
      "A credential is hardcoded",
      "A broken hash algorithm is used",
      "Untrusted code is compiled at run time",
      "setwd() changes global state",
      "library() or require() used inside a package",
      "attach() modifies the search path",
      "<<- assigns outside the current scope",
      "gets() reads without a bound",
      "strcpy() or strcat() writes without a bound",
      "sprintf() writes without a bound",
      "printf() uses a non-literal format string",
      "system() runs a non-literal command",
      "mktemp() creates a predictable temporary name",
      "Archive extraction can escape the target directory",
      "TLS certificate verification is disabled",
      "A non-cryptographic RNG builds a secret",
      "A temporary file is created in a shared directory",
      "A file is made world-writable",
      "Request data is rendered as HTML",
      "Request data controls an outbound URL",
      "Request data controls a regular expression"
    ),
    level = c(
      "error", "error", "error", "warning", "error",
      "error", "warning", "error", "note", "note", "warning", "note",
      "error", "warning", "warning", "error", "error", "warning",
      "error", "error", "warning", "warning", "warning", "error", "error",
      "warning"
    ),
    cwe = c(
      "CWE-78", "CWE-95", "CWE-89", "CWE-22", "CWE-502",
      "CWE-798", "CWE-327", "CWE-94", "CWE-668", "CWE-710", "CWE-710", "CWE-710",
      "CWE-242", "CWE-120", "CWE-120", "CWE-134", "CWE-78", "CWE-377",
      "CWE-22", "CWE-295", "CWE-330", "CWE-377", "CWE-732", "CWE-79",
      "CWE-918", "CWE-1333"
    ),
    severity = c(
      9.8, 9.3, 9.8, 7.5, 8.8,
      8.0, 5.3, 9.3, 3.0, 2.0, 3.0, 2.0,
      9.8, 7.5, 7.5, 9.0, 9.8, 5.0,
      8.1, 7.4, 5.9, 5.0, 6.5, 6.1, 7.2, 5.3
    ),
    precision = c(
      "high", "high", "high", "medium", "medium",
      "medium", "high", "high", "high", "high", "high", "high",
      "high", "medium", "medium", "medium", "medium", "high",
      "high", "high", "medium", "high", "high", "medium", "medium", "medium"
    ),
    description = c(
      paste0(
        "A value derived from commandArgs(), an environment variable or ",
        "console input is passed to system(), system2(), shell() or pipe()."
      ),
      paste0(
        "A value derived from an untrusted source is passed to eval() or ",
        "evalq(), allowing arbitrary code execution."
      ),
      paste0(
        "A value derived from an untrusted source is concatenated into a ",
        "statement passed to a DBI query function."
      ),
      paste0(
        "A value derived from an untrusted source is used as a path by a ",
        "file function, allowing reads or writes outside the intended directory."
      ),
      "readRDS(), load() or unserialize() is called on a path derived from untrusted input.",
      paste0(
        "A string literal that looks like a credential is assigned to a name ",
        "such as password, token or api_key."
      ),
      "digest(), tools::md5sum() or OpenSSL is used with MD5 or SHA-1.",
      paste0(
        "A value derived from an untrusted source is passed to ",
        "Rcpp::sourceCpp(), Rcpp::cppFunction(), Rcpp::evalCpp() or ",
        "inline::cfunction(), which compiles and runs arbitrary C++."
      ),
      "setwd() inside package code changes the process working directory and breaks other code.",
      paste0(
        "library() or require() inside package code attaches a package that ",
        "DESCRIPTION does not declare."
      ),
      "attach() puts a data frame or environment on the search path and shadows names.",
      paste0(
        "<<- writes to a variable in an enclosing environment, which makes ",
        "behaviour depend on call order."
      ),
      "gets() has no bound and was removed from C11; it cannot be used safely.",
      paste0(
        "strcpy() and strcat() write without a bound; a longer source ",
        "overflows the destination buffer."
      ),
      paste0(
        "sprintf() writes without a bound; a longer formatted result ",
        "overflows the destination buffer. Use snprintf()."
      ),
      paste0(
        "printf() or Rprintf() is called with a format string that is not a ",
        "literal, so format specifiers from the data are interpreted."
      ),
      paste0(
        "system() or popen() is called with a command that is not a literal, ",
        "so the data reaches a shell."
      ),
      paste0(
        "mktemp() or tmpnam() returns a predictable name; use mkstemp() ",
        "or a platform temporary file API."
      ),
      paste0(
        "untar() or unzip() extracts an archive whose entry names are not ",
        "validated, so a crafted archive can write outside the target directory."
      ),
      paste0(
        "ssl_verifypeer or ssl_verifyhost is set to 0, which disables ",
        "certificate validation for the request."
      ),
      paste0(
        "sample(), runif() or rnorm() builds a value whose name says it is a ",
        "secret; the Mersenne-Twister stream is predictable. Use ",
        "openssl::rand_bytes()."
      ),
      paste0(
        "tempfile() writes into a shared or attacker-controlled directory; ",
        "use the default tempdir() or a directory with restrictive permissions."
      ),
      "Sys.chmod() sets mode 0777, so every local user can write the file.",
      paste0(
        "shiny::HTML() or htmltools::HTML() renders data from a request ",
        "without escaping, which is cross-site scripting."
      ),
      paste0(
        "The URL passed to httr or curl comes from request data, so the ",
        "server can be made to reach internal addresses."
      ),
      paste0(
        "The pattern passed to grepl(), gsub() or stringr comes from request ",
        "data, so a crafted pattern can backtrack catastrophically."
      )
    ),
    stringsAsFactors = FALSE
  )
}

# rule id -> taint kind used by sinks and sanitizers
rc_rule_kind <- function() {
  c(
    RC1001 = "command", RC1002 = "eval", RC1003 = "sql",
    RC1004 = "path", RC1005 = "deser", RC1008 = "eval",
    RC1009 = "path", RC1012 = "path", RC1014 = "html", RC1015 = "url",
    RC1016 = "regex"
  )
}

rc_sources <- function() {
  data.frame(
    name = c(
      "commandArgs", "Sys.getenv", "readline", "scan", "menu",
      "file.choose", "readLines"
    ),
    pkg = c("base", "base", "base", "base", "utils", "utils", "base"),
    only = c(NA, NA, NA, NA, NA, NA, "stdin"),
    stringsAsFactors = FALSE
  )
}

# name, package, kind, positions of the argument that carries the payload
rc_sinks <- function() {
  data.frame(
    rule = c(
      "RC1001", "RC1001", "RC1001", "RC1001",
      "RC1002", "RC1002",
      "RC1003", "RC1003", "RC1003", "RC1003",
      "RC1003", "RC1003", "RC1003",
      "RC1004", "RC1004", "RC1004", "RC1004", "RC1004",
      "RC1004", "RC1004", "RC1004", "RC1004",
      "RC1005", "RC1005", "RC1005",
      "RC1008", "RC1008", "RC1008", "RC1008",
      "RC1009", "RC1009", "RC1012", "RC1014", "RC1014",
      "RC1015", "RC1015", "RC1015", "RC1015",
      "RC1016", "RC1016", "RC1016", "RC1016", "RC1016", "RC1016"
    ),
    name = c(
      "system", "system2", "shell", "pipe",
      "eval", "evalq",
      "dbGetQuery", "dbExecute", "dbSendQuery", "dbSendStatement",
      "dbGetQuery", "dbGetQuery", "dbExecute",
      "read.csv", "read.table", "read.delim", "readLines", "source",
      "file.remove", "unlink", "download.file", "saveRDS",
      "readRDS", "load", "unserialize",
      "sourceCpp", "cppFunction", "evalCpp", "cfunction",
      "untar", "unzip", "tempfile", "HTML", "HTML",
      "GET", "POST", "VERB", "curl_fetch_memory",
      "grepl", "gsub", "sub", "str_detect", "str_replace", "str_replace_all"
    ),
    pkg = c(
      "base", "base", "base", "base",
      "base", "base",
      "DBI", "DBI", "DBI", "DBI",
      "RSQLite", "odbc", "RSQLite",
      "utils", "utils", "utils", "base", "base",
      "base", "base", "utils", "base",
      "base", "base", "base",
      "Rcpp", "Rcpp", "Rcpp", "inline",
      "utils", "utils", "base", "htmltools", "shiny",
      "httr", "httr", "httr", "curl",
      "base", "base", "base", "stringr", "stringr", "stringr"
    ),
    args = c(
      "1", "1,2", "1", "1",
      "1", "1",
      "2", "2", "2", "2",
      "2", "2", "2",
      "1", "1", "1", "1", "1",
      "1", "1", "1", "2",
      "1", "1", "1",
      "1", "1", "1", "1",
      "1", "1", "2", "1", "1",
      "1", "1", "2", "1",
      "1", "1", "1", "2", "2", "2"
    ),
    stringsAsFactors = FALSE
  )
}

rc_sanitizers <- function() {
  data.frame(
    name = c(
      "shQuote", "dbQuoteString", "dbQuoteIdentifier",
      "basename", "normalizePath", "path_sanitize", "match.arg",
      "htmlEscape"
    ),
    pkg = c("base", "DBI", "DBI", "base", "base", "fs", "base", "htmltools"),
    kind = c("command", "sql", "sql", "path", "path", "path", "all", "html"),
    stringsAsFactors = FALSE
  )
}

# Calls whose result carries the taint of their arguments.
rc_propagators <- function() {
  c(
    "paste", "paste0", "sprintf", "file.path", "gsub", "sub", "trimws",
    "tolower", "toupper", "c", "list", "unlist", "as.character", "format",
    "enc2utf8", "strsplit", "ifelse", "switch", "identity", "rev",
    "unique", "sort", "rep", "substr", "substring", "glue", "glue_sql",
    "str_c", "str_glue"
  )
}

# Shiny and Plumber put untrusted input behind `$` on these objects.
rc_request_objects <- c("input", "req", "request", "session")

rc_matches <- function(name, pkg, want_name, want_pkg) {
  if (!identical(name, want_name)) {
    return(FALSE)
  }
  is.na(want_pkg) || is.na(pkg) || identical(pkg, want_pkg)
}
