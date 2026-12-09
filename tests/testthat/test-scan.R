# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("R Markdown chunks keep their document line numbers", {
  dir <- tempfile("quarry")
  dir.create(dir)
  writeLines(c(
    "---",
    "title: demo",
    "---",
    "",
    "```{r}",
    "system(commandArgs(TRUE))",
    "```"
  ), file.path(dir, "README.Rmd"))
  result <- quarry_scan(dir, quiet = TRUE)
  expect_identical(result$findings$file, "README.Rmd")
  expect_identical(result$findings$line, 6L)
})

test_that("Quarto and Sweave chunks are read too", {
  dir <- tempfile("quarry")
  dir.create(dir)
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
  result <- quarry_scan(dir, quiet = TRUE)
  expect_setequal(result$files, c("doc.qmd", "doc.Rnw"))
  expect_identical(nrow(result$findings), 2L)
})

test_that("unparseable files are reported as errors, not findings", {
  dir <- tempfile("quarry")
  dir.create(dir)
  writeLines("f <- function(", file.path(dir, "broken.R"))
  result <- quarry_scan(dir, quiet = TRUE)
  expect_identical(nrow(result$errors), 1L)
  expect_identical(result$errors$file, "broken.R")
  expect_identical(nrow(result$findings), 0L)
})

test_that("dependencies and build output are skipped", {
  dir <- tempfile("quarry")
  dir.create(file.path(dir, "renv"), recursive = TRUE)
  dir.create(file.path(dir, "R"), recursive = TRUE)
  writeLines("system(commandArgs(TRUE))", file.path(dir, "renv", "x.R"))
  writeLines("x <- 1", file.path(dir, "R", "x.R"))
  result <- quarry_scan(dir, quiet = TRUE)
  expect_identical(result$files, "R/x.R")
})

test_that("min_level filters what is returned", {
  dir <- tempfile("quarry")
  dir.create(file.path(dir, "R"), recursive = TRUE)
  writeLines(c("setwd('/tmp')", "system(commandArgs(TRUE))"),
             file.path(dir, "R", "x.R"))
  all <- quarry_scan(dir, quiet = TRUE)
  errors <- quarry_scan(dir, min_level = "error", quiet = TRUE)
  expect_true(nrow(all$findings) > nrow(errors$findings))
  expect_true(all(errors$findings$level == "error"))
})

test_that("include and exclude select rules", {
  dir <- tempfile("quarry")
  dir.create(dir)
  writeLines(c("setwd('/tmp')", "system(commandArgs(TRUE))"),
             file.path(dir, "x.R"))
  only <- quarry_scan(dir, include = "RQ1001", quiet = TRUE)
  expect_identical(unique(only$findings$rule), "RQ1001")

  without <- quarry_scan(dir, exclude = "RQ1001", quiet = TRUE)
  expect_false("RQ1001" %in% without$findings$rule)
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
