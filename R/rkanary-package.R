# SPDX-License-Identifier: GPL-3.0-or-later

#' rkanary: semantic code analysis for R
#'
#' `rkanary` parses R source into a positioned tree, tracks taint from
#' untrusted inputs to dangerous sinks, and reports the result as SARIF,
#' GitLab SAST or plain text. It has no runtime dependencies beyond base R,
#' so it can run in any CI job that already has R.
#'
#' The entry points are \code{\link{rkanary_scan}} for a directory or file,
#' \code{\link{rkanary_rules}} for the catalogue, and \code{\link{rkanary_sarif}} for the report
#' GitHub code scanning reads.
#'
#' @keywords internal
#' @useDynLib rkanary, .registration = TRUE
"_PACKAGE"
