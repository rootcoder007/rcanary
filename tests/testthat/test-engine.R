# SPDX-License-Identifier: LicenseRef-Proprietary

# The rule runner's detector kinds, exercised with rules written here
# rather than the shipped catalogue.

with_rules <- function(dcf, code, file) {
  rules <- tempfile("rules")
  on.exit(unlink(rules, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(rules))
  writeLines(dcf, file.path(rules, "t.dcf"))
  src <- tempfile("src")
  stopifnot(dir.create(src))
  writeLines(code, file.path(src, file))
  old <- options(rcanary.rules_dir = rules)
  on.exit({
    options(old)
    rm(list = ls(rc_rule_cache), envir = rc_rule_cache)
  })
  rm(list = ls(rc_rule_cache), envir = rc_rule_cache)
  rcanary_scan(src, quiet = TRUE)
}

rule <- function(detect) {
  c("Id: RC9901", "Slug: t", "CWE: CWE-78", "Title: t", "Level: error",
    "Precision: high", "Languages: python", "Engine: detect",
    paste0("Detect: ", detect))
}

test_that("tree-sitter parses and returns a node table", {
  nodes <- rcanary_tree("os.system(cmd)", "python")
  expect_true(all(c("call", "attribute", "identifier") %in% nodes$type))
  expect_true("python" %in% rcanary_languages()$language)
})

test_that("a query detector honours its predicates", {
  q <- 'python q (call function: (attribute) @f (#eq? @f "os.system")) @hit'
  hit <- with_rules(rule(q), "import os\nos.system(cmd)", "a.py")
  expect_true("RC9901" %in% hit$findings$rule)
  expect_identical(hit$findings$line[hit$findings$rule == "RC9901"], 2L)
  miss <- with_rules(rule(q), "import os\nos.getcwd()", "a.py")
  expect_false("RC9901" %in% miss$findings$rule)
})

test_that("comments are masked and string contents blanked for rc", {
  hit <- with_rules(rule("python rc \\beval\\s*\\("), "eval(x)", "a.py")
  expect_true("RC9901" %in% hit$findings$rule)
  quiet <- with_rules(rule("python rc \\beval\\s*\\("), "# eval(x)\ns = 'eval(x)'", "a.py")
  expect_false("RC9901" %in% quiet$findings$rule)
})

test_that("a flow detector follows assignments within a file", {
  f <- "python flow request\\.args => \\bos\\.system\\s*\\( || shlex\\.quote"
  hit <- with_rules(rule(f), "u = request.args['u']\ncmd = 'ls ' + u\nos.system(cmd)", "a.py")
  expect_true("RC9901" %in% hit$findings$rule)
  safe <- with_rules(rule(f), "u = shlex.quote(request.args['u'])\nos.system('ls ' + u)", "a.py")
  expect_false("RC9901" %in% safe$findings$rule)
})

test_that("file-level conditions gate a detector", {
  d <- "python rc \\bpickle\\.loads\\s*\\( && \\bimport\\s+pickle !! hmac"
  bare <- with_rules(rule(d), "import pickle\npickle.loads(b)", "a.py")
  signed <- with_rules(rule(d), "import pickle, hmac\npickle.loads(b)", "a.py")
  expect_true("RC9901" %in% bare$findings$rule)
  expect_false("RC9901" %in% signed$findings$rule)
})

test_that("every CWE is a rule or a checklist item", {
  cwe <- rcanary_cwe()
  expect_identical(nrow(cwe), 956L)
  expect_false(any(cwe$status == "not covered"))
  expect_identical(sum(cwe$status == "checklist"), 6L)
})

test_that("scan results list the checklist items as needing confirmation", {
  dir <- tempfile()
  stopifnot(dir.create(dir))
  writeLines("x <- 1", file.path(dir, "a.R"))
  res <- rcanary_scan(dir, quiet = TRUE)
  expect_identical(nrow(res$checklist), 6L)
  expect_match(rcanary_text(res), "need confirmation")
  expect_length(rcanary_sarif(res)$runs[[1]]$properties$needsConfirmation, 6L)
})

test_that("quality rules run only when asked for", {
  dir <- tempfile()
  stopifnot(dir.create(dir))
  writeLines("f <- function() 1", file.path(dir, "a.R"))
  prologue <- rcanary_rules()$id[rcanary_rules()$slug == "missing-file-prologue"]
  expect_false(prologue %in% rcanary_scan(dir, quiet = TRUE)$findings$rule)
  expect_true(prologue %in% rcanary_scan(dir, quiet = TRUE, quality = TRUE)$findings$rule)
})

test_that("every CWE in view 1000 has a rule, refs or a checklist question", {
  tab <- utils::read.delim(system.file("cwe", "cwe.tsv", package = "rcanary"),
                           quote = "", colClasses = "character",
                           na.strings = character())
  expect_identical(nrow(tab), 956L)
  cwe <- rcanary_cwe()
  agg <- tab$class == "aggregate"
  chk <- tab$class == "checklist"
  expect_true(all(nzchar(tab$refs[agg])), label = "aggregate rows carry refs")
  expect_true(all(nzchar(tab$question[chk])), label = "checklist rows carry a question")
  expect_true(all(nzchar(cwe$rules[!chk])), label = "rule rows resolve to rule ids")
})

test_that("layer rules read a .rcanary-layers map when one is present", {
  dir <- tempfile()
  stopifnot(
    dir.create(file.path(dir, "store"), recursive = TRUE),
    dir.create(file.path(dir, "screens"))
  )
  writeLines("data: ^store/", file.path(dir, ".rcanary-layers"))
  writeLines("orders <- function(con) DBI::dbGetQuery(con, 'SELECT 1')",
             file.path(dir, "store", "q.R"))
  writeLines("x <- DBI::dbGetQuery(con, 'SELECT 1')", file.path(dir, "screens", "a.R"))
  id <- rcanary_rules()$id[rcanary_rules()$slug == "data-access-bypasses-manager"]
  hits <- rcanary_scan(dir, include = id, quiet = TRUE)$findings
  expect_identical(hits$file, "screens/a.R")
})

test_that("a finding led by masked blanks sits on the line of its first token", {
  scan1 <- function(src) {
    dir <- tempfile("src")
    stopifnot(dir.create(dir))
    writeLines(src, file.path(dir, "x.R"))
    rcanary_scan(dir, quiet = TRUE)$findings
  }
  src <- c("f <- function() {", "  # a comment the scanner blanks",
           "  quit(status = 1)", "}")
  hit <- scan1(src)
  expect_identical(hit$line[hit$rule == "RC6407"], 3L)
  ign <- sub("1)$", "1) # rcanary: ignore RC6407", src)
  expect_false("RC6407" %in% scan1(ign)$rule)
})
