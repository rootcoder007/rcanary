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
