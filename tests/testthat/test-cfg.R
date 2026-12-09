# SPDX-License-Identifier: LicenseRef-Proprietary

slice_code <- function(code, line, col = 1L) {
  path <- tempfile(fileext = ".R")
  writeLines(code, path)
  rcanary_slice(path, line, col)
}

test_that("the CFG has a back edge for a loop", {
  ast <- rcanary_parse("for (i in 1:3) {\n  x <- i\n}", file = "x.R")
  cfg <- rc_cfg(ast, ast$roots)
  loop <- ast$roots[[1L]]
  expect_true(any(cfg$edges$to == loop))
  expect_true(any(cfg$edges$from == loop))
})

test_that("the slice keeps the reaching definition only", {
  sliced <- slice_code(c("x <- 1", "x <- 2", "system(x)"), 3)
  expect_identical(sliced$line, c(2L, 3L))
  expect_identical(sliced$text, c("x <- 2", "system(x)"))
})

test_that("an unrelated assignment is not in the slice", {
  sliced <- slice_code(c("x <- 1", "y <- 2", "system(x)"), 3)
  expect_identical(sliced$line, c(1L, 3L))
})

test_that("the slice works inside a function", {
  sliced <- slice_code(c(
    "f <- function() {",
    "  cmd <- commandArgs()",
    "  system(cmd)",
    "}"
  ), 3)
  expect_identical(sliced$line, c(2L, 3L))
})

test_that("both branches of a conditional reach the sink", {
  sliced <- slice_code(c(
    "if (a) {",
    "  x <- 1",
    "} else {",
    "  x <- 2",
    "}",
    "system(x)"
  ), 6)
  expect_true(all(c(2L, 4L, 6L) %in% sliced$line))
})

test_that("the loop variable's definition is in the slice", {
  sliced <- slice_code(c(
    "for (i in 1:3) {",
    "  x <- i",
    "  print(x)",
    "}"
  ), 3)
  expect_identical(sliced$line, c(1L, 2L, 3L))
})

test_that("a position in leading whitespace snaps to the statement", {
  sliced <- slice_code(c("x <- 1", "  system(x)"), 2, 1)
  expect_identical(sliced$line, c(1L, 2L))
})

test_that("the CLI slice command prints a slice", {
  path <- tempfile(fileext = ".R")
  writeLines(c("x <- 1", "system(x)"), path)
  out <- capture.output(status <- rcanary_cli(c("slice", paste0(path, ":2"))))
  expect_identical(status, 0L)
  expect_match(paste(out, collapse = "\n"), "system\\(x\\)")
  expect_identical(rcanary_cli("slice"), 2L)
})
