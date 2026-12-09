# SPDX-License-Identifier: LicenseRef-Proprietary

scan_lines <- function(lines, name = "test.R") {
  dir <- tempfile("quarry")
  dir.create(dir)
  path <- file.path(dir, name)
  dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
  writeLines(lines, path, useBytes = TRUE)
  quarry_scan(dir, quiet = TRUE)
}

scan_code <- function(..., name = "test.R") {
  scan_lines(as.character(c(...)), name = name)
}
