# SPDX-License-Identifier: LicenseRef-Proprietary

# Every rule carries a bad example that must fire and, unless the rule is
# about something missing from a whole repository, a good example that
# must not. Both live in the rule file (inst/rules/*.dcf).

rule_fixture <- function(rec, which) {
  code <- rcanary:::rc_dcf_text(rec[[which]])
  file <- rec[["Test-File"]]
  if (grepl("\\.(php|phtml)$", file) && !grepl("<\\?php", code)) {
    code <- paste0("<?php\n", code)
  }
  dir <- tempfile("rule")
  path <- file.path(dir, file)
  dir.create(dirname(path), recursive = TRUE, showWarnings = FALSE)
  writeLines(code, path, useBytes = TRUE)
  hits <- rcanary_scan(dir, include = rec[["Id"]], quiet = TRUE)
  unlink(dir, recursive = TRUE)
  hits
}

db <- rcanary:::rc_rule_db()

test_that("every rule has a unique id and slug and a bad example", {
  expect_false(anyDuplicated(db$meta$id) > 0)
  expect_false(anyDuplicated(db$meta$slug) > 0)
  for (rec in db$records) {
    expect_false(is.null(rec[["Bad"]]) || is.na(rec[["Bad"]]), label = rec[["Id"]])
    expect_false(is.null(rec[["Test-File"]]) || is.na(rec[["Test-File"]]), label = rec[["Id"]])
  }
})

for (rec in db$records) {
  test_that(sprintf("%s %s fires on its bad example", rec[["Id"]], rec[["Slug"]]), {
    res <- rule_fixture(rec, "Bad")
    expect_true(rec[["Id"]] %in% res$findings$rule,
                label = paste(rec[["Id"]], "on bad example"))
    expect_equal(nrow(res$errors), 0L)
  })
  if (!is.null(rec[["Good"]]) && !is.na(rec[["Good"]])) {
    test_that(sprintf("%s %s is quiet on its good example", rec[["Id"]], rec[["Slug"]]), {
      res <- rule_fixture(rec, "Good")
      expect_false(rec[["Id"]] %in% res$findings$rule,
                   label = paste(rec[["Id"]], "on good example"))
    })
  }
}
