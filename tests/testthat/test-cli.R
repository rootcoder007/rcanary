# SPDX-License-Identifier: GPL-3.0-or-later

test_that("--version and help exit cleanly", {
  expect_output(
    rkanary_cli("--version"),
    paste0("rkanary ", utils::packageVersion("rkanary")),
    fixed = TRUE
  )
  expect_identical(rkanary_cli("--version"), 0L)
  expect_output(rkanary_cli("--help"), "usage: rkanary scan")
})

test_that("the rules command lists the catalogue", {
  expect_output(rkanary_cli("rules"), "RC1001")
})

test_that("scan exits 1 on findings and 0 when clean", {
  dir <- tempfile("rkanary")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(dir))
  writeLines("system(commandArgs(TRUE))", file.path(dir, "a.R"))
  expect_identical(rkanary_cli(c("scan", dir, "--quiet")), 1L)
  expect_identical(rkanary_cli(c("scan", dir, "--exit-zero", "--quiet")), 0L)

  clean <- tempfile("rkanary")
  stopifnot(dir.create(clean))
  writeLines("x <- 1", file.path(clean, "a.R"))
  expect_identical(rkanary_cli(c("scan", clean, "--quiet")), 0L)
})

test_that("--format sarif writes a report that parses", {
  skip_if_not_installed("jsonlite")
  dir <- tempfile("rkanary")
  stopifnot(dir.create(dir))
  writeLines("system(commandArgs(TRUE))", file.path(dir, "a.R"))
  out <- tempfile(fileext = ".sarif")
  status <- rkanary_cli(c("scan", dir, "--format", "sarif", "--output", out,
                          "--quiet"))
  expect_identical(status, 1L)
  report <- jsonlite::fromJSON(out, simplifyVector = FALSE)
  expect_identical(report$version, "2.1.0")
})

test_that("unknown options and bad values exit 2", {
  expect_identical(rkanary_cli(c("scan", "--nope")), 2L)
  expect_identical(rkanary_cli(c("scan", "--format", "xml")), 2L)
  expect_identical(rkanary_cli(c("scan", "--min-level")), 2L)
})

test_that("github format emits workflow annotations", {
  dir <- tempfile("rkanary")
  stopifnot(dir.create(dir))
  writeLines("system(commandArgs(TRUE))", file.path(dir, "a.R"))
  text <- capture.output(rkanary_cli(c("scan", dir, "--format", "github",
                                       "--quiet")))
  expect_match(paste(text, collapse = "\n"), "^::error file=")
})

test_that("multiple paths are accepted", {
  a <- tempfile("rkanary")
  stopifnot(dir.create(a))
  b <- tempfile("rkanary")
  stopifnot(dir.create(b))
  writeLines("system(commandArgs(TRUE))", file.path(a, "a.R"))
  writeLines("eval(parse(text = '1'))", file.path(b, "b.R"))
  out <- tempfile(fileext = ".json")
  rkanary_cli(c("scan", a, b, "--format", "json", "--output", out, "--quiet"))
  parsed <- jsonlite::fromJSON(out, simplifyVector = FALSE)
  expect_length(parsed$findings, 2L)
})
