# SPDX-License-Identifier: GPL-3.0-or-later

# Shapes that fired on real CRAN packages and are not defects, each next to
# the defect the rule exists for.

hits <- function(code, file) {
  dir <- withr::local_tempdir()
  dir.create(file.path(dir, dirname(file)), recursive = TRUE,
             showWarnings = FALSE)
  writeLines(code, file.path(dir, file))
  rkanary_scan(dir)$findings$rule
}

id_of <- function(slug) {
  rules <- rkanary_rules()
  rules$id[rules$slug == slug]
}

expect_rule <- function(slug, file, bad, good) {
  expect_true(id_of(slug) %in% hits(bad, file), label = paste(slug, "bad"))
  for (code in good) {
    expect_false(id_of(slug) %in% hits(code, file),
                 label = paste(slug, "good:", code[[1L]]))
  }
}

test_that("a return under a braceless if does not make code unreachable", {
  expect_rule(
    "unreachable-code", "a.c",
    "int f(int a) { return a; a++; }",
    c("int f(int a) { if (a > 0) return 1; return 0; }",
      "int f(int a) { if (a) return 1; else return 2; }",
      "int f(int a) { return a; /* done */ }")
  )
})

test_that(">= is not an assignment in a condition", {
  expect_rule(
    "assign-in-condition", "a.c",
    "void f(int a) { if (a = 1) g(); }",
    c("void f(int a) { if(a>=kMin) g(); }",
      "void f(S *s) { if (s->n >= 0) g(); }")
  )
})

test_that("a for-loop condition is not a comparison without effect", {
  expect_rule(
    "comparison-no-effect", "a.c",
    "void f(int n) { n == 0; run(n); }",
    "void f(int n) { for (int i = 0; i != n; ++i) run(i); }"
  )
})

test_that("a method called index() is not the obsolete libc index()", {
  expect_rule(
    "obsolete-function", "a.c",
    "char *f(char *s) { return index(s, 'a'); }",
    c("int f(I it) { return it.index(); }",
      "double f(S c) { return effective_size(index(name)); }")
  )
})

test_that("close() deferred to exit is not a use after release", {
  expect_rule(
    "wrong-phase-operation", "a.R",
    "f <- function(con) { close(con); readLines(con) }",
    c("f <- function(p) { con <- file(p); on.exit(close(con)); readLines(con) }",
      "f <- function(p) { con <- file(p); withr::defer(close(con)); readLines(con) }")
  )
})

test_that("names repeated in nested lists are not duplicate keys", {
  expect_rule(
    "duplicate-list-names", "a.R",
    "x <- list(a = 1, b = 2, a = 3)",
    "x <- list(f = function() { g(a = 1) }, h = function() { g(a = 2) })"
  )
})

test_that("preprocessor lines and other objects' error() are not format calls", {
  expect_false("RC3004" %in% hits("#pragma warning(disable : 4505)", "a.cpp"))
  expect_false("RC3004" %in% hits("void f() { error(U_BAD); }", "a.cpp"))
  expect_false("RC3004" %in% hits(
    c("#include <R.h>", "void f(Log l, int x) { l.error(x); }"), "a.cpp"
  ))
  expect_true("RC3004" %in% hits(
    c("#include <R.h>", "void f(char *s) { error(s); }"), "a.c"
  ))
})

test_that("sprintf of a constant string is not unbounded", {
  expect_false("RC3003" %in% hits('void f(char *b) { sprintf(b, "OK"); }', "a.c"))
  expect_true("RC3003" %in% hits('void f(char *b, char *s) { sprintf(b, "%s", s); }', "a.c"))
})

test_that("minified bundles are not scanned", {
  expect_length(hits("function f(a){return a;a++}", "x.min.js"), 0L)
})

test_that("a closing macro after return is not unreachable code", {
  expect_rule(
    "unreachable-code", "a.cpp",
    "int f(int a) { return a; a++; }",
    "SEXP f() {\n  BEGIN_CPP\n  return R_NilValue;\n  END_CPP\n}"
  )
})

test_that("freeing on a branch that returns is not a use after release", {
  expect_rule(
    "use-after-release", "a.c",
    "void f(char *p) { free(p); use(p); }",
    "int f(char *p, int e) { if (e) { free(p); return 1; } use(p); return 0; }"
  )
})

test_that("repeated bullet names in cli vectors are not duplicate keys", {
  expect_rule(
    "duplicate-list-names", "a.R",
    "x <- c(a = 1, b = 2, a = 3)",
    'msg <- c("Failed.", i = "Check the input.", i = "Then retry.")'
  )
})

test_that("macro format strings and va_list wrappers are not reported", {
  r <- "#include <R.h>"
  expect_false("RC3004" %in% hits(c(r, "void f() { Rf_warning(MSG__RECYCLE); }"), "a.c"))
  expect_false("RC3004" %in% hits(
    c(r, "void f(char *b, const char *m, va_list a) { vsnprintf(b, 9, m, a); }"), "a.c"
  ))
  expect_true("RC3004" %in% hits(c(r, "void f(char *msg) { Rf_warning(msg); }"), "a.c"))
})
