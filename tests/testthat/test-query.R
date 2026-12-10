# SPDX-License-Identifier: LicenseRef-Proprietary

# The file outlives this helper and is removed when the calling test ends.
query_source <- function(lines, env = parent.frame()) {
  path <- tempfile(fileext = ".R")
  writeLines(lines, path, useBytes = TRUE)
  do.call(on.exit, list(bquote(unlink(.(path))), add = TRUE), envir = env)
  path
}

test_that("a call is found by name", {
  path <- query_source(c("  x <- system(\"ls\")", "print(x)"))

  hits <- rcanary_query(path, type = "call", name = "system")
  expect_identical(nrow(hits), 1L)
  expect_identical(hits$type, "call")
  expect_identical(hits$name, "system")
  expect_identical(hits$line, 1L)
  expect_identical(hits$col, 8L)
  expect_identical(hits$text, "x <- system(\"ls\")")
  expect_type(hits$node, "integer")

  # Both filters are case-sensitive, and the name filter alone also works.
  expect_identical(nrow(rcanary_query(path, type = "call", name = "System")), 0L)
  expect_identical(nrow(rcanary_query(path, name = "print")), 1L)
})

test_that("an assignment is found by variable", {
  path <- query_source(c("total <- 1", "count = 2", "3 -> other"))

  hits <- rcanary_query(path, type = "assignment", name = "total")
  expect_identical(nrow(hits), 1L)
  expect_identical(hits$type, "assignment")
  expect_identical(hits$name, "total")
  expect_identical(hits$line, 1L)

  expect_identical(
    rcanary_query(path, type = "assignment", name = "count")$line,
    2L
  )
  expect_identical(
    rcanary_query(path, type = "assignment", name = "other")$line,
    3L
  )
})

test_that("a function literal is found", {
  path <- query_source("f <- function(a) a + 1")

  hits <- rcanary_query(path, type = "function")
  expect_identical(nrow(hits), 1L)
  expect_identical(hits$type, "function")
  # A literal has no name of its own; the binding carries the name.
  expect_true(is.na(hits$name))
  expect_identical(rcanary_query(path, type = "assignment", name = "f")$line, 1L)
})

test_that("the empty frame has the documented columns", {
  path <- query_source("# only a comment")

  facts <- rcanary_facts(path)
  expect_s3_class(facts, "data.frame")
  expect_identical(nrow(facts), 0L)
  expect_named(
    facts,
    c("node", "parent", "type", "name", "line", "col", "text")
  )
  expect_identical(
    unname(vapply(facts, typeof, character(1))),
    c("integer", "integer", "character", "character", "integer",
      "integer", "character")
  )

  # A query that matches nothing keeps the same shape.
  expect_named(rcanary_query(path, type = "call"), names(facts))
})

test_that("an unknown type yields zero rows", {
  path <- query_source("f <- function(x) system(x)")

  hits <- rcanary_query(path, type = "nonsense")
  expect_identical(nrow(hits), 0L)
  expect_named(hits, names(rcanary_facts(path)))
  expect_identical(nrow(rcanary_query(path, type = "Call")), 0L)
})

test_that("an unparseable file yields zero rows", {
  path <- query_source("x <- (")

  facts <- rcanary_facts(path)
  expect_identical(nrow(facts), 0L)
  expect_named(facts, c("node", "parent", "type", "name", "line",
                        "col", "text"))
  expect_identical(nrow(rcanary_query(path, type = "call")), 0L)
  expect_identical(nrow(rcanary_query(path)), 0L)
})
