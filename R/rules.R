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
  rc_rule_db()$meta
}

# rule id -> taint kind used by sinks and sanitizers; a taint rule without
# a Kind field uses its own id, so only its own sanitizers clear it.
rc_rule_kind <- function() {
  db <- rc_rule_db()
  ids <- unique(db$sinks$rule)
  out <- stats::setNames(ids, ids)
  out[names(db$kinds)] <- db$kinds
  out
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

# name, package, kind, positions of the argument that carries the payload;
# read from the Sink fields of the rule files.
rc_sinks <- function() {
  rc_rule_db()$sinks
}

rc_sanitizers <- function() {
  base <- data.frame(
    name = c(
      "shQuote", "dbQuoteString", "dbQuoteIdentifier",
      "basename", "normalizePath", "path_sanitize", "match.arg",
      "htmlEscape"
    ),
    pkg = c("base", "DBI", "DBI", "base", "base", "fs", "base", "htmltools"),
    kind = c("command", "sql", "sql", "path", "path", "path", "all", "html"),
    stringsAsFactors = FALSE
  )
  rbind(base, rc_rule_db()$sanitizers)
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
