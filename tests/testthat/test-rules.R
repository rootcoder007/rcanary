# SPDX-License-Identifier: LicenseRef-Proprietary

# Every rule carries a bad example that must fire and, unless the rule is
# about something missing from a whole repository, a good example that
# must not. Both live in the rule file (inst/rules/*.dcf).

write_fixture <- function(dir, file, code) {
  lines <- strsplit(code, "\n", fixed = TRUE)[[1L]]
  marks <- grep("^==> (.+) <==$", lines)
  if (!length(marks)) {
    marks <- 0L
    lines <- c(paste0("==> ", file, " <=="), lines)
    marks <- 1L
  }
  ends <- c(marks[-1L] - 1L, length(lines))
  for (k in seq_along(marks)) {
    path <- file.path(dir, sub("^==> (.+) <==$", "\\1", lines[[marks[[k]]]]))
    body <- if (ends[[k]] > marks[[k]]) lines[(marks[[k]] + 1L):ends[[k]]] else character()
    if (grepl("\\.(php|phtml)$", path) && !any(grepl("<?php", body, fixed = TRUE))) {
      body <- c("<?php", body)
    }
    stopifnot(dir.exists(dirname(path)) || dir.create(dirname(path), recursive = TRUE))
    writeLines(body, path, useBytes = TRUE)
  }
}

# Bad and Good may hold several files, each after a line `==> path <==`.
rule_fixture <- function(rec, which) {
  dir <- tempfile("rule")
  write_fixture(dir, rec[["Test-File"]], rc_dcf_text(rec[[which]]))
  hits <- rcanary_scan(dir, include = rec[["Id"]], quiet = TRUE)
  unlink(dir, recursive = TRUE)
  hits
}

db <- rc_rule_db()

test_that("every rule has a unique id and slug and a bad example", {
  expect_false(anyDuplicated(db$meta$id) > 0)
  expect_false(anyDuplicated(db$meta$slug) > 0)
  for (rec in db$records) {
    expect_false(is.null(rec[["Bad"]]), label = rec[["Id"]])
    expect_false(is.na(rec[["Bad"]]), label = rec[["Id"]])
    expect_false(is.null(rec[["Test-File"]]), label = rec[["Id"]])
    expect_false(is.na(rec[["Test-File"]]), label = rec[["Id"]])
  }
})

for (rec in db$records) {
  test_that(sprintf("%s %s fires on its bad example", rec[["Id"]], rec[["Slug"]]), {
    res <- rule_fixture(rec, "Bad")
    expect_true(rec[["Id"]] %in% res$findings$rule,
                label = paste(rec[["Id"]], "on bad example"))
    expect_identical(nrow(res$errors), 0L)
  })
  if (!is.null(rec[["Good"]]) && !is.na(rec[["Good"]])) {
    test_that(sprintf("%s %s is quiet on its good example", rec[["Id"]], rec[["Slug"]]), {
      res <- rule_fixture(rec, "Good")
      expect_false(rec[["Id"]] %in% res$findings$rule,
                   label = paste(rec[["Id"]], "on good example"))
    })
  }
}
