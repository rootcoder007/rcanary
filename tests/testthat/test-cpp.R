# SPDX-License-Identifier: LicenseRef-Proprietary

scan_cpp <- function(lines, name = "src/x.cpp") {
  dir <- tempfile("rcanary")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(file.path(dir, "src"), recursive = TRUE))
  writeLines(c("Package: demo", "Version: 0.0.1"), file.path(dir, "DESCRIPTION"))
  path <- file.path(dir, name)
  stopifnot(dir.exists(dirname(path)) || dir.create(dirname(path), recursive = TRUE))
  writeLines(lines, path)
  rcanary_scan(dir, quiet = TRUE)
}

test_that("the C extractor reports the unbounded and shell sinks", {
  result <- scan_cpp(c(
    "void f(const char *s) {",
    "  char buf[16];",
    "  gets(buf);",
    "  strcpy(buf, s);",
    "  sprintf(buf, \"%s\", s);",
    "  printf(s);",
    "  system(s);",
    "  mktemp(\"/tmp/XXXXXX\");",
    "}"
  ))
  expect_setequal(
    unique(result$findings$rule),
    c("RC3001", "RC3002", "RC3003", "RC3004", "RC3005", "RC3006")
  )
  expect_identical(result$findings$file[[1L]], "src/x.cpp")
})

test_that("literals, bounded calls and comments are clean", {
  result <- scan_cpp(c(
    "void f(const char *s) {",
    "  char buf[16];",
    "  snprintf(buf, sizeof(buf), \"%s\", s);",
    "  strncpy(buf, s, sizeof(buf) - 1);",
    "  printf(\"%s\", s);",
    "  system(\"ls\");",
    "  const char *msg = \"gets(buf)\";",
    "  // strcpy(buf, s);",
    "  /* system(s); */",
    "}"
  ))
  expect_identical(nrow(result$findings), 0L)
})

test_that("only src/ and inst/include are scanned inside a package", {
  outside <- scan_cpp("void f() { gets(); }", name = "R/x.cpp")
  expect_identical(nrow(outside$findings), 0L)

  header <- scan_cpp("void f() { gets(); }", name = "inst/include/x.h")
  expect_identical(nrow(header$findings), 1L)
})

test_that("a suppression comment clears one C finding", {
  result <- scan_cpp(c(
    "void f(const char *s) {",
    "  // rcanary: ignore RC3002",
    "  strcpy(buf, s);",
    "  gets(buf);",
    "}"
  ))
  expect_identical(result$findings$rule, "RC3001")
})

test_that("rule filters apply to C findings", {
  dir <- tempfile("rcanary")
  stopifnot(dir.create(file.path(dir, "src"), recursive = TRUE))
  writeLines(c("Package: demo", "Version: 0.0.1"), file.path(dir, "DESCRIPTION"))
  writeLines(c(
    "void f(const char *s) {",
    "  strcpy(buf, s);",
    "  gets(buf);",
    "}"
  ), file.path(dir, "src", "x.cpp"))
  filtered <- rcanary_scan(dir, exclude = "RC3002", quiet = TRUE)
  expect_false("RC3002" %in% filtered$findings$rule)
  expect_true("RC3001" %in% filtered$findings$rule)
})

# A package whose R code passes `arg` to an exported Rcpp function.
scan_rcpp <- function(arg, cpp_body) {
  dir <- tempfile("rcanary")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(
    dir.create(file.path(dir, "R"), recursive = TRUE),
    dir.create(file.path(dir, "src"))
  )
  writeLines(c("Package: demo", "Version: 0.0.1"), file.path(dir, "DESCRIPTION"))
  writeLines(c(
    "run_cmd <- function(cmd, n) {",
    "  .Call(`_demo_run_cmd`, cmd, n)",
    "}"
  ), file.path(dir, "R", "RcppExports.R"))
  writeLines(c(
    "go <- function() {",
    paste0("  run_cmd(", arg, ", 1L)"),
    "}"
  ), file.path(dir, "R", "go.R"))
  writeLines(c(
    "#include <Rcpp.h>",
    "// [[Rcpp::export]]",
    "int run_cmd(std::string cmd, int n) {",
    cpp_body,
    "}"
  ), file.path(dir, "src", "run.cpp"))
  rcanary_scan(dir, quiet = TRUE)$findings
}

test_that("a tainted R value reaching system() in an exported C++ function is reported", {
  f <- scan_rcpp("commandArgs(TRUE)[1]", c(
    "  std::string line = \"ls \" + cmd;",
    "  return system(line.c_str());"
  ))
  hit <- f[f$rule == "RC1001", ]
  expect_identical(nrow(hit), 1L)
  expect_identical(hit$file, "R/RcppExports.R")
  expect_match(hit$message, "system\\(\\) in the C\\+\\+ function run_cmd \\(run.cpp:5\\)")
})

test_that("a literal argument, or a command the parameter does not reach, is not", {
  lit <- scan_rcpp("\"ls\"", "  return system(cmd.c_str());")
  expect_false("RC1001" %in% lit$rule)
  fixed <- scan_rcpp("commandArgs(TRUE)[1]", c(
    "  std::string other = \"date\";",
    "  return system(other.c_str());"
  ))
  expect_false(any(fixed$rule == "RC1001" & grepl("C++ function", fixed$message, fixed = TRUE)))
})

test_that("C++ parameter lists split at top-level commas only", {
  expect_identical(
    rc_cpp_params("const std::map<int, int>& m, std::string s = \"a,b\", int n"),
    c("m", "s", "n")
  )
  expect_identical(rc_cpp_params("void"), character())
  expect_identical(rc_cpp_closure("std::string a = x + \"y\"; b << a; int c = 1;", "x"),
                   c("x", "a", "b"))
})
