# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("the tree keeps source positions and source-order siblings", {
  ast <- quarry_parse("f <- function(x) x + 1", file = "demo.R")
  expect_s3_class(ast, "quarry_ast")
  expect_identical(ast$file, "demo.R")
  expect_length(ast$roots, 1L)

  assign <- ast$roots[[1L]]
  def <- qy_assign_info(ast, assign)
  expect_identical(def$var, "f")
  expect_identical(def$op, "<-")

  body <- qy_kids(ast, assign)
  expect_identical(qy_line(ast, assign), 1L)
  expect_identical(qy_col(ast, assign), 1L)
})

test_that("siblings come back in source order, not id order", {
  ast <- quarry_parse("x <- 1 + 2", file = "demo.R")
  def <- qy_assign_info(ast, ast$roots[[1L]])
  value <- def$value
  kids <- qy_kids(ast, value)
  expect_identical(qy_tok(ast, kids), c("expr", "'+'", "expr"))
  expect_identical(qy_txt(ast, qy_kids(ast, kids[[1L]])[[1L]]), "1")
  expect_identical(qy_txt(ast, qy_kids(ast, kids[[3L]])[[1L]]), "2")
})

test_that("calls are recognised with their arguments and namespace", {
  ast <- quarry_parse("base::system('ls', intern = TRUE)", file = "demo.R")
  call <- ast$roots[[1L]]
  expect_true(qy_is_call(ast, call))
  info <- qy_callee(ast, call)
  expect_identical(info$name, "system")
  expect_identical(info$pkg, "base")
  expect_false(info$method)

  args <- qy_args(ast, call)
  expect_length(args, 2L)
  expect_identical(qy_string(ast, args[[1L]]$id), "ls")
  expect_identical(args[[2L]]$name, "intern")
})

test_that("$ methods and replacement calls resolve to the right target", {
  ast <- quarry_parse("obj$run(1)", file = "demo.R")
  info <- qy_callee(ast, ast$roots[[1L]])
  expect_identical(info$name, "run")
  expect_true(info$method)

  ast <- quarry_parse("names(x) <- 'a'", file = "demo.R")
  def <- qy_assign_info(ast, ast$roots[[1L]])
  expect_identical(def$var, "x")

  ast <- quarry_parse("df$col <- 1", file = "demo.R")
  def <- qy_assign_info(ast, ast$roots[[1L]])
  expect_identical(def$var, "df")
})

test_that("function literals, including the lambda form, are recognised", {
  ast <- quarry_parse("f <- function(a, b = 2) a", file = "demo.R")
  def <- qy_assign_info(ast, ast$roots[[1L]])
  expect_true(qy_is_function(ast, def$value))
  fn <- qy_fn_info(ast, def$value, "f")
  expect_identical(fn$formals, c("a", "b"))
  expect_false(is.null(fn$defaults$b))

  ast <- quarry_parse("f <- \\(x) x", file = "demo.R")
  def <- qy_assign_info(ast, ast$roots[[1L]])
  expect_true(qy_is_function(ast, def$value))
})

test_that("comments are captured off the tree", {
  ast <- quarry_parse("x <- 1 # note", file = "demo.R")
  expect_identical(ast$comments$text, "# note")
  expect_identical(ast$comments$line, 1L)
})

test_that("empty input parses to an empty tree", {
  ast <- quarry_parse("", file = "empty.R")
  expect_length(ast$roots, 0L)
  expect_identical(nrow(ast$pd), 0L)
})
