# SPDX-License-Identifier: LicenseRef-Proprietary

# The tool that finds pinned transitive dependencies must not have any. This
# is the mcp/wcmatch class of Dependabot alert: a tool pins a dependency, the
# pin caps a security update, and the only fix is upstream. rcanary keeps its
# runtime surface to base R, so there is nothing to pin and nothing to cap.
test_that("the runtime dependency surface stays empty", {
  desc <- utils::packageDescription("rcanary")
  expect_false(is.null(desc))
  imports <- if (is.null(desc$Imports)) "" else desc$Imports
  packages <- trimws(strsplit(imports, ",", fixed = TRUE)[[1L]])
  packages <- packages[nzchar(packages)]
  expect_setequal(packages, c("stats", "utils"))
  expect_null(desc$Remotes)
})
