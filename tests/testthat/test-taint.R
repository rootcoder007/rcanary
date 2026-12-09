# SPDX-License-Identifier: LicenseRef-Proprietary

expect_rule <- function(result, rule) {
  expect_true(rule %in% result$findings$rule,
              info = paste("expected", rule, "in",
                           paste(result$findings$rule, collapse = ", ")))
}

expect_no_rule <- function(result, rule) {
  expect_false(rule %in% result$findings$rule,
               info = paste("unexpected", rule, "in",
                            paste(result$findings$rule, collapse = ", ")))
}

test_that("command injection is reported and shQuote clears it", {
  hit <- scan_code(
    "cmd <- commandArgs(trailingOnly = TRUE)",
    "system(cmd)"
  )
  expect_rule(hit, "RQ1001")

  safe <- scan_code(
    "cmd <- commandArgs(trailingOnly = TRUE)",
    "system(shQuote(cmd))"
  )
  expect_no_rule(safe, "RQ1001")
})

test_that("a sanitized branch does not clear an unsanitized sibling", {
  result <- scan_code(
    "cmd <- commandArgs(TRUE)",
    "system(paste(cmd, shQuote('literal')))"
  )
  expect_rule(result, "RQ1001")
})

test_that("sources propagate through paste, sprintf and assignments", {
  result <- scan_code(
    "a <- Sys.getenv('X')",
    "b <- paste0('echo ', a)",
    "cmd <- sprintf('%s', b)",
    "system(cmd)"
  )
  expect_rule(result, "RQ1001")
})

test_that("unknown functions do not invent taint", {
  result <- scan_code(
    "x <- commandArgs(TRUE)",
    "y <- nchar(x)",
    "system('echo clean')"
  )
  expect_no_rule(result, "RQ1001")
})

test_that("eval(parse()) is reported even without a known source", {
  result <- scan_code("eval(parse(text = '1 + 1'))")
  expect_rule(result, "RQ1002")

  clean <- scan_code("eval(1 + 1)")
  expect_no_rule(clean, "RQ1002")
})

test_that("SQL injection reads the statement argument, not the connection", {
  result <- scan_code(
    "id <- Sys.getenv('ID')",
    "q <- paste0('select * from t where id = ', id)",
    "DBI::dbGetQuery(con, q)"
  )
  expect_rule(result, "RQ1003")
  expect_identical(result$findings$rule[[1L]], "RQ1003")

  safe <- scan_code(
    "id <- Sys.getenv('ID')",
    "DBI::dbGetQuery(con, 'select * from t where id = ?', params = list(id))"
  )
  expect_no_rule(safe, "RQ1003")
})

test_that("path traversal is reported on file sinks", {
  result <- scan_code(
    "f <- commandArgs(TRUE)[1]",
    "read.csv(f)"
  )
  expect_rule(result, "RQ1004")

  safe <- scan_code(
    "f <- commandArgs(TRUE)[1]",
    "read.csv(file.path('data', basename(f)))"
  )
  expect_no_rule(safe, "RQ1004")
})

test_that("deserialization of untrusted input is reported", {
  result <- scan_code(
    "f <- commandArgs(TRUE)[1]",
    "readRDS(f)"
  )
  expect_rule(result, "RQ1005")
})

test_that("hardcoded credentials are reported, placeholders are not", {
  result <- scan_code(
    "api_key <- 'abcd1234efgh5678'",
    "Sys.setenv(SERVICE_TOKEN = 'zzzz9999yyyy8888')"
  )
  expect_rule(result, "RQ1006")

  safe <- scan_code(
    "api_key <- Sys.getenv('API_KEY')",
    "password <- 'changeme'"
  )
  expect_no_rule(safe, "RQ1006")
})

test_that("weak hashes are reported in their three spellings", {
  result <- scan_code(
    "digest::digest(x, algo = 'md5')",
    "tools::md5sum(f)",
    "openssl::sha1(x)"
  )
  expect_identical(sum(result$findings$rule == "RQ1007"), 3L)

  safe <- scan_code("digest::digest(x, algo = 'sha256')")
  expect_no_rule(safe, "RQ1007")
})

test_that("package hygiene rules only fire in R/", {
  pkg <- scan_lines("setwd('/tmp')", name = "R/bad.R")
  expect_rule(pkg, "RQ2001")

  test <- scan_lines("setwd(tempdir())", name = "tests/testthat/test-x.R")
  expect_no_rule(test, "RQ2001")

  lib <- scan_lines(c("library(dplyr)", "require(ggplot2)"), name = "R/bad.R")
  expect_identical(sum(lib$findings$rule == "RQ2002"), 2L)

  sup <- scan_lines("x <<- 1", name = "R/bad.R")
  expect_rule(sup, "RQ2004")
})

test_that("taint crosses local function calls in the same file", {
  result <- scan_code(
    "run <- function(x) system(x)",
    "main <- function() run(commandArgs(TRUE))"
  )
  expect_rule(result, "RQ1001")
})

test_that("taint crosses files through the package function index", {
  dir <- tempfile("quarry")
  dir.create(file.path(dir, "R"), recursive = TRUE)
  writeLines("helper <- function(x) system(x)", file.path(dir, "R", "a.R"))
  writeLines(c(
    "run <- function() {",
    "  helper(commandArgs(TRUE))",
    "}"
  ), file.path(dir, "R", "b.R"))
  result <- quarry_scan(dir, quiet = TRUE)
  expect_rule(result, "RQ1001")
  expect_identical(result$findings$file[[1L]], "R/a.R")
})

test_that("an uncalled helper with an untainted parameter stays quiet", {
  result <- scan_code("helper <- function(x) system(x)")
  expect_no_rule(result, "RQ1001")
})

test_that("Shiny and Plumber request objects are sources", {
  shiny <- scan_code(
    "server <- function(input, output) {",
    "  system(input$cmd)",
    "}"
  )
  expect_rule(shiny, "RQ1001")

  plumber <- scan_code(
    "run <- function(req) {",
    "  system(req$args$cmd)",
    "}"
  )
  expect_rule(plumber, "RQ1001")
})

test_that("ignore comments are scoped to one line or the next", {
  result <- scan_code(
    "# quarry: ignore RQ1001",
    "system(commandArgs(TRUE))",
    "system(commandArgs(TRUE)) # quarry: ignore",
    "system(commandArgs(TRUE))"
  )
  expect_identical(result$findings$line, 4L)
})

test_that("a rule-specific ignore does not hide another rule", {
  result <- scan_code(
    "# quarry: ignore RQ1001",
    "eval(parse(text = '1'))"
  )
  expect_rule(result, "RQ1002")
})

test_that("ignore-file clears the whole file", {
  result <- scan_code(
    "# quarry: ignore-file",
    "system(commandArgs(TRUE))"
  )
  expect_identical(nrow(result$findings), 0L)
})

test_that("--no-ignore equivalent reports suppressed findings", {
  dir <- tempfile("quarry")
  dir.create(dir)
  writeLines(c(
    "# quarry: ignore",
    "system(commandArgs(TRUE))"
  ), file.path(dir, "a.R"))
  expect_identical(nrow(quarry_scan(dir, quiet = TRUE)$findings), 0L)
  expect_identical(nrow(quarry_scan(dir, ignore = FALSE, quiet = TRUE)$findings), 1L)
})
test_that("Rcpp compilation entry points are eval sinks", {
  result <- scan_code(
    "code <- commandArgs(TRUE)[1]",
    "Rcpp::sourceCpp(code)"
  )
  expect_rule(result, "RQ1008")

  safe <- scan_code("Rcpp::sourceCpp('src/foo.cpp')")
  expect_no_rule(safe, "RQ1008")
})
