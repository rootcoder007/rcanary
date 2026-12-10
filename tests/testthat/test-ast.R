# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("the tree keeps source positions and source-order siblings", {
  ast <- rcanary_parse("f <- function(x) x + 1", file = "demo.R")
  expect_s3_class(ast, "rcanary_ast")
  expect_identical(ast$file, "demo.R")
  expect_length(ast$roots, 1L)

  assign <- ast$roots[[1L]]
  def <- rc_assign_info(ast, assign)
  expect_identical(def$var, "f")
  expect_identical(def$op, "<-")

  body <- rc_kids(ast, assign)
  expect_identical(rc_line(ast, assign), 1L)
  expect_identical(rc_col(ast, assign), 1L)
})

test_that("siblings come back in source order, not id order", {
  ast <- rcanary_parse("x <- 1 + 2", file = "demo.R")
  def <- rc_assign_info(ast, ast$roots[[1L]])
  value <- def$value
  kids <- rc_kids(ast, value)
  expect_identical(rc_tok(ast, kids), c("expr", "'+'", "expr"))
  expect_identical(rc_txt(ast, rc_kids(ast, kids[[1L]])[[1L]]), "1")
  expect_identical(rc_txt(ast, rc_kids(ast, kids[[3L]])[[1L]]), "2")
})

test_that("calls are recognised with their arguments and namespace", {
  ast <- rcanary_parse("base::system('ls', intern = TRUE)", file = "demo.R")
  call <- ast$roots[[1L]]
  expect_true(rc_is_call(ast, call))
  info <- rc_callee(ast, call)
  expect_identical(info$name, "system")
  expect_identical(info$pkg, "base")
  expect_false(info$method)

  args <- rc_args(ast, call)
  expect_length(args, 2L)
  expect_identical(rc_string(ast, args[[1L]]$id), "ls")
  expect_identical(args[[2L]]$name, "intern")
})

test_that("$ methods and replacement calls resolve to the right target", {
  ast <- rcanary_parse("obj$run(1)", file = "demo.R")
  info <- rc_callee(ast, ast$roots[[1L]])
  expect_identical(info$name, "run")
  expect_true(info$method)

  ast <- rcanary_parse("names(x) <- 'a'", file = "demo.R")
  def <- rc_assign_info(ast, ast$roots[[1L]])
  expect_identical(def$var, "x")

  ast <- rcanary_parse("df$col <- 1", file = "demo.R")
  def <- rc_assign_info(ast, ast$roots[[1L]])
  expect_identical(def$var, "df")
})

test_that("function literals, including the lambda form, are recognised", {
  ast <- rcanary_parse("f <- function(a, b = 2) a", file = "demo.R")
  def <- rc_assign_info(ast, ast$roots[[1L]])
  expect_true(rc_is_function(ast, def$value))
  fn <- rc_fn_info(ast, def$value, "f")
  expect_identical(fn$formals, c("a", "b"))
  expect_false(is.null(fn$defaults$b))

  ast <- rcanary_parse("f <- \\(x) x", file = "demo.R")
  def <- rc_assign_info(ast, ast$roots[[1L]])
  expect_true(rc_is_function(ast, def$value))
})

test_that("comments are captured off the tree", {
  ast <- rcanary_parse("x <- 1 # note", file = "demo.R")
  expect_identical(ast$comments$text, "# note")
  expect_identical(ast$comments$line, 1L)
})

test_that("empty input parses to an empty tree", {
  ast <- rcanary_parse("", file = "empty.R")
  expect_length(ast$roots, 0L)
  expect_identical(nrow(ast$pd), 0L)
})

test_that("node lookups by id give NA for an id the file does not have", {
  ast <- rcanary_parse("f <- function(x) x + 1", "a.R")
  ids <- ast$pd$id
  expect_identical(rc_tok(ast, ids), unname(ast$token[as.character(ids)]))
  expect_true(is.na(rc_tok(ast, 0L)))
  expect_true(is.na(rc_txt(ast, max(ids) + 10L)))
  expect_identical(rc_kids(ast, max(ids) + 10L), integer())
  expect_identical(rc_kids(ast, NA_integer_), integer())
})
