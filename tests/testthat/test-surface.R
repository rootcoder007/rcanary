# SPDX-License-Identifier: LicenseRef-Proprietary

# The tool that finds pinned transitive dependencies must not have any. This
# is the mcp/wcmatch class of Dependabot alert: a tool pins a dependency, the
# pin caps a security update, and the only fix is upstream. rcanary keeps its
# runtime surface to base R, so there is nothing to pin and nothing to cap.
test_that("the runtime dependency surface stays empty", {
  desc <- read.dcf(testthat::test_path("..", "..", "DESCRIPTION"))
  imports <- if ("Imports" %in% colnames(desc)) desc[1L, "Imports"] else ""
  packages <- trimws(strsplit(imports, ",", fixed = TRUE)[[1L]])
  expect_setequal(packages, c("stats", "utils"))
  expect_false("Remotes" %in% colnames(desc))
})
