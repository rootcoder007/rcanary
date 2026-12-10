# SPDX-License-Identifier: LicenseRef-Proprietary

fires <- function(...) {
  file <- withr::local_tempfile(fileext = ".R")
  writeLines(c(...), file)
  "RC1001" %in% rcanary_scan(file)$findings$rule
}

test_that("a value overwritten before the sink is clean", {
  expect_false(fires("x <- commandArgs(TRUE)", 'x <- "ls"', "system(x)"))
  expect_false(fires(
    "f <- function() {", "  x <- readline()", "  x <- shQuote(x)",
    "  system(x)", "}"
  ))
})

test_that("taint assigned after the sink does not reach back", {
  expect_false(fires('x <- "ls"', "system(x)", "x <- commandArgs(TRUE)"))
})

test_that("either branch of an if reaches the sink", {
  expect_true(fires(
    "if (a) x <- commandArgs(TRUE) else x <- 'ls'", "system(x)"
  ))
  expect_true(fires("x <- commandArgs(TRUE)", "if (a) x <- 'ls'", "system(x)"))
})

test_that("a loop carries taint around its back edge", {
  expect_true(fires(
    "x <- 'ls'", "for (i in 1:3) {", "  system(x)", "  x <- readline()", "}"
  ))
  expect_true(fires(
    "x <- 'ls'", "while (go()) {", "  system(x)", "  x <- readline()", "}"
  ))
  expect_true(fires("for (cmd in commandArgs(TRUE)) system(cmd)"))
})

test_that("assignments inside call arguments and into elements only add", {
  expect_true(fires(
    "x <- 'ls'", "tryCatch({ x <- readline() }, error = identity)", "system(x)"
  ))
  expect_true(fires("x <- commandArgs(TRUE)", "x[2] <- 'a'", "system(x)"))
})

test_that("a call sees the variables as they are at the call", {
  expect_true(fires(
    "x <- commandArgs(TRUE)", "run <- function() system(x)", "run()"
  ))
})
