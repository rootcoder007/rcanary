# SPDX-License-Identifier: LicenseRef-Proprietary

#' rcanary: semantic code analysis for R
#'
#' `rcanary` parses R source into a positioned tree, tracks taint from
#' untrusted inputs to dangerous sinks, and reports the result as SARIF,
#' GitLab SAST or plain text. It has no runtime dependencies beyond base R,
#' so it can run in any CI job that already has R.
#'
#' The entry points are \code{\link{rcanary_scan}} for a directory or file,
#' \code{\link{rcanary_rules}} for the catalogue, and \code{\link{rcanary_sarif}} for the report
#' GitHub code scanning reads.
#'
#' @keywords internal
#' @useDynLib rcanary, .registration = TRUE
"_PACKAGE"
