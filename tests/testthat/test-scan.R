# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("R Markdown chunks keep their document line numbers", {
  dir <- tempfile("rcanary")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(dir))
  writeLines(c(
    "---",
    "title: demo",
    "---",
    "",
    "```{r}",
    "system(commandArgs(TRUE))",
    "```"
  ), file.path(dir, "README.Rmd"))
  result <- rcanary_scan(dir, quiet = TRUE)
  expect_identical(result$findings$file, "README.Rmd")
  expect_identical(result$findings$line, 6L)
})

test_that("Quarto and Sweave chunks are read too", {
  dir <- tempfile("rcanary")
  stopifnot(dir.create(dir))
  writeLines(c(
    "# Title",
    "",
    "```{r}",
    "system(commandArgs(TRUE))",
    "```"
  ), file.path(dir, "doc.qmd"))
  writeLines(c(
    "\\documentclass{article}",
    "<<chunk>>=",
    "system(commandArgs(TRUE))",
    "@"
  ), file.path(dir, "doc.Rnw"))
  result <- rcanary_scan(dir, quiet = TRUE)
  expect_setequal(result$files, c("doc.qmd", "doc.Rnw"))
  expect_identical(nrow(result$findings), 2L)
})

test_that("unparseable files are reported as errors, not findings", {
  dir <- tempfile("rcanary")
  stopifnot(dir.create(dir))
  writeLines("f <- function(", file.path(dir, "broken.R"))
  result <- rcanary_scan(dir, quiet = TRUE)
  expect_identical(nrow(result$errors), 1L)
  expect_identical(result$errors$file, "broken.R")
  expect_identical(nrow(result$findings), 0L)
})

test_that("dependencies and build output are skipped", {
  dir <- tempfile("rcanary")
  stopifnot(
    dir.create(file.path(dir, "renv"), recursive = TRUE),
    dir.create(file.path(dir, "R"), recursive = TRUE)
  )
  writeLines("system(commandArgs(TRUE))", file.path(dir, "renv", "x.R"))
  writeLines("x <- 1", file.path(dir, "R", "x.R"))
  result <- rcanary_scan(dir, quiet = TRUE)
  expect_identical(result$files, "R/x.R")
})

test_that("min_level filters what is returned", {
  dir <- tempfile("rcanary")
  stopifnot(dir.create(file.path(dir, "R"), recursive = TRUE))
  writeLines(c("setwd('/tmp')", "system(commandArgs(TRUE))"),
             file.path(dir, "R", "x.R"))
  all <- rcanary_scan(dir, quiet = TRUE)
  errors <- rcanary_scan(dir, min_level = "error", quiet = TRUE)
  expect_gt(nrow(all$findings), nrow(errors$findings))
  expect_true(all(errors$findings$level == "error"))
})

test_that("include and exclude select rules", {
  dir <- tempfile("rcanary")
  stopifnot(dir.create(dir))
  writeLines(c("setwd('/tmp')", "system(commandArgs(TRUE))"),
             file.path(dir, "x.R"))
  only <- rcanary_scan(dir, include = "RC1001", quiet = TRUE)
  expect_identical(unique(only$findings$rule), "RC1001")

  without <- rcanary_scan(dir, exclude = "RC1001", quiet = TRUE)
  expect_false("RC1001" %in% without$findings$rule)
})

test_that("the result prints and coerces to a data frame", {
  result <- scan_code("system(commandArgs(TRUE))")
  expect_output(print(result), "1 finding")
  expect_s3_class(as.data.frame(result), "data.frame")
  expect_identical(nrow(as.data.frame(result)), 1L)
})

test_that("a clean scan is an empty, typed result", {
  result <- scan_code("x <- 1")
  expect_identical(nrow(result$findings), 0L)
  expect_true(all(c("rule", "file", "line", "level") %in%
                    names(result$findings)))
  expect_output(print(result), "0 findings")
})

test_that("several scan paths are reported relative to their common folder", {
  top <- tempfile("rcanary")
  on.exit(unlink(top, recursive = TRUE), add = TRUE)
  stopifnot(
    dir.create(file.path(top, "R"), recursive = TRUE),
    dir.create(file.path(top, "tests"), recursive = TRUE)
  )
  writeLines("system(commandArgs(TRUE))", file.path(top, "R", "a.R"))
  writeLines("system(commandArgs(TRUE))", file.path(top, "tests", "b.R"))
  res <- rcanary_scan(file.path(top, c("R", "tests")), quiet = TRUE)
  expect_setequal(unique(res$findings$file), c("R/a.R", "tests/b.R"))
})

test_that("a swallowed error is flagged unless the next line checks it", {
  bare <- scan_code("f <- function(u) {",
                    "  x <- tryCatch(readLines(u), error = function(e) NULL)",
                    "  x", "}")
  expect_true(all(c("RC4130", "RC4620") %in% bare$findings$rule))
  held <- scan_code("f <- function(u) {",
                    "  x <- tryCatch(readLines(u), error = function(e) NULL)",
                    "  if (is.null(x)) stop(\"cannot read \", u)", "  x", "}")
  expect_false(any(c("RC4130", "RC4620") %in% held$findings$rule))
})

test_that("an unchecked call is flagged, one passed as an argument is not", {
  bare <- scan_code("f <- function(d) {", "  dir.create(d)", "}")
  expect_true("RC4610" %in% bare$findings$rule)
  used <- scan_code("f <- function(d) {", "  stopifnot(",
                    "    dir.create(d)", "  )", "}")
  expect_false("RC4610" %in% used$findings$rule)
})
