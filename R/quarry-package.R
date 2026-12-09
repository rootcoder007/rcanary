# SPDX-License-Identifier: LicenseRef-Proprietary

#' quarry: semantic code analysis for R
#'
#' `quarry` parses R source into a positioned tree, tracks taint from
#' untrusted inputs to dangerous sinks, and reports the result as SARIF,
#' GitLab SAST or plain text. It has no runtime dependencies beyond base R,
#' so it can run in any CI job that already has R.
#'
#' The entry points are \code{\link{quarry_scan}} for a directory or file,
#' \code{\link{quarry_rules}} for the catalogue, and \code{\link{quarry_sarif}} for the report
#' GitHub code scanning reads.
#'
#' @keywords internal
"_PACKAGE"
