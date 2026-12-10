# SPDX-License-Identifier: LicenseRef-Proprietary

scan_lines <- function(lines, name = "test.R") {
  dir <- tempfile("rcanary")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(dir))
  path <- file.path(dir, name)
  stopifnot(dir.exists(dirname(path)) || dir.create(dirname(path), recursive = TRUE))
  writeLines(lines, path, useBytes = TRUE)
  rcanary_scan(dir, quiet = TRUE)
}

scan_code <- function(..., name = "test.R") {
  scan_lines(as.character(c(...)), name = name)
}
