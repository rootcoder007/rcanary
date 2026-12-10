# SPDX-License-Identifier: LicenseRef-Proprietary

internal <- function(name, ...) {
  getFromNamespace(name, "rcanary")(...)
}

write_sca_description <- function(dir, lines = NULL) {
  if (is.null(lines)) {
    lines <- c(
      "Package: demo",
      "Title: A Demo Package",
      "Version: 0.1.0",
      "Depends: R (>= 4.1.0), methods",
      "Imports:",
      "    cli (>= 3.6.0),",
      "    jsonlite,",
      "    rlang (= 1.1.0)",
      "Suggests: testthat (>= 3.0.0)",
      "LinkingTo: Rcpp (1.0.0)"
    )
  }
  path <- file.path(dir, "DESCRIPTION")
  writeLines(lines, path, useBytes = TRUE)
  path
}

write_sca_lock <- function(dir) {
  writeLines(c(
    "{",
    '  "R": {',
    '    "Version": "4.5.3",',
    '    "Repositories": []',
    "  },",
    '  "Packages": {',
    '    "cli": {',
    '      "Package": "cli",',
    '      "Version": "3.6.2",',
    '      "Source": "Repository"',
    "    },",
    '    "rlang": {',
    '      "Package": "rlang",',
    '      "Version": "1.1.4",',
    '      "Source": "Repository"',
    "    }",
    "  }",
    "}"
  ), file.path(dir, "renv.lock"), useBytes = TRUE)
}

empty_findings_frame <- function() {
  data.frame(
    package = character(),
    version = character(),
    id = character(),
    summary = character(),
    severity = character(),
    fixed = character(),
    stringsAsFactors = FALSE
  )
}

test_that("dependency fields are parsed with their version constraints", {
  dir <- tempfile("rcanary-sca")
  on.exit(unlink(dir, recursive = TRUE), add = TRUE)
  stopifnot(dir.create(dir))
  write_sca_description(dir)

  deps <- internal("rc_parse_deps", dir)

  expect_s3_class(deps, "data.frame")
  expect_named(deps, c("package", "version", "source"))
  expect_identical(nrow(deps), 6L)
  expect_false("R" %in% deps$package)
  expect_setequal(
    deps$package,
    c("methods", "cli", "jsonlite", "rlang", "testthat", "Rcpp")
  )

  version <- function(name) deps$version[deps$package == name]
  expect_identical(version("cli"), "3.6.0")
  expect_identical(version("rlang"), "1.1.0")
  expect_identical(version("testthat"), "3.0.0")
  expect_identical(version("Rcpp"), "1.0.0")
  expect_true(is.na(version("jsonlite")))
  expect_true(is.na(version("methods")))

  source <- function(name) deps$source[deps$package == name]
  expect_identical(source("methods"), "Depends")
  expect_identical(source("cli"), "Imports")
  expect_identical(source("testthat"), "Suggests")
  expect_identical(source("Rcpp"), "LinkingTo")
})

test_that("a path to a DESCRIPTION file is accepted", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  file <- write_sca_description(dir)

  expect_identical(internal("rc_parse_deps", file), internal("rc_parse_deps", dir))
})

test_that("a missing DESCRIPTION yields an empty typed frame", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))

  deps <- internal("rc_parse_deps", dir)
  expect_named(deps, c("package", "version", "source"))
  expect_identical(nrow(deps), 0L)

  expect_identical(nrow(internal("rc_read_renv", dir)), 0L)
})

test_that("renv.lock pins are read as packages with versions", {
  skip_if_not_installed("jsonlite")
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  write_sca_lock(dir)

  lock <- internal("rc_read_renv", dir)

  expect_named(lock, c("package", "version", "source"))
  expect_identical(lock$package, c("cli", "rlang"))
  expect_identical(lock$version, c("3.6.2", "1.1.4"))
  expect_identical(lock$source, c("renv", "renv"))
  expect_false("R" %in% lock$package)
})

test_that("rcanary_sca returns OSV findings for the resolved dependencies", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  write_sca_description(dir)
  seen <- new.env(parent = emptyenv())

  finding <- data.frame(
    package = "cli",
    version = "3.6.2",
    id = "GHSA-0000-0000-0000",
    summary = "Example advisory",
    severity = "HIGH",
    fixed = "3.6.3",
    stringsAsFactors = FALSE
  )
  old <- options(rcanary.osv_query = function(pkgs) {
    seen$pkgs <- pkgs
    finding
  })
  on.exit(options(old), add = TRUE)

  findings <- rcanary_sca(dir)

  expect_identical(findings, finding)
  expect_named(
    findings,
    c("package", "version", "id", "summary", "severity", "fixed")
  )
  expect_identical(nrow(seen$pkgs), 6L)
  expect_setequal(
    seen$pkgs$package,
    c("methods", "cli", "jsonlite", "rlang", "testthat", "Rcpp")
  )
  expect_identical(seen$pkgs$version[seen$pkgs$package == "cli"], "3.6.0")
})

test_that("the locked version wins over the declared constraint", {
  skip_if_not_installed("jsonlite")
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  write_sca_description(dir)
  write_sca_lock(dir)
  seen <- new.env(parent = emptyenv())

  old <- options(rcanary.osv_query = function(pkgs) {
    seen$pkgs <- pkgs
    empty_findings_frame()
  })
  on.exit(options(old), add = TRUE)

  expect_identical(nrow(rcanary_sca(dir)), 0L)
  cli <- seen$pkgs[seen$pkgs$package == "cli", , drop = FALSE]
  expect_identical(nrow(cli), 1L)
  expect_identical(cli$version, "3.6.2")
  expect_identical(seen$pkgs$version[seen$pkgs$package == "rlang"], "1.1.4")
})

test_that("a clean project returns no findings", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  write_sca_description(dir)

  old <- options(rcanary.osv_query = function(pkgs) empty_findings_frame())
  on.exit(options(old), add = TRUE)

  findings <- rcanary_sca(dir)
  expect_named(findings, names(empty_findings_frame()))
  expect_identical(nrow(findings), 0L)
})

test_that("a directory without dependencies is checked without a request", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))

  findings <- rcanary_sca(dir)
  expect_named(findings, names(empty_findings_frame()))
  expect_identical(nrow(findings), 0L)
})

test_that("rc_osv_query returns an empty typed frame without packages", {
  empty <- empty_findings_frame()
  expect_identical(internal("rc_osv_query", empty[, c("package", "version")]), empty)
  one <- data.frame(package = "cli", stringsAsFactors = FALSE)
  expect_identical(internal("rc_osv_query", one), empty)
})

test_that("advisory details are flattened into severity and fixed columns", {
  vuln <- list(
    id = "RSEC-0000-1",
    summary = "Example advisory",
    database_specific = list(severity = "HIGH"),
    affected = list(
      list(
        package = list(name = "demo"),
        ranges = list(list(events = list(
          list(introduced = "0"),
          list(fixed = "1.2.3")
        )))
      ),
      list(
        package = list(name = "other"),
        ranges = list(list(events = list(list(fixed = "9.9.9"))))
      )
    )
  )
  expect_identical(internal("rc_osv_severity", vuln), "HIGH")
  expect_identical(internal("rc_osv_fixed", vuln, "demo"), "1.2.3")

  cvss <- list(severity = list(list(type = "CVSS_V3", score = "CVSS:3.1/AV:N/AC:L")))
  expect_identical(internal("rc_osv_severity", cvss), "CVSS:3.1/AV:N/AC:L")
  expect_true(is.na(internal("rc_osv_severity", list())))
  expect_true(is.na(internal("rc_osv_fixed", list(id = "x"), "demo")))
})
test_that("requirements.txt pins are read and ranges are skipped", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  writeLines(c(
    "# comment",
    "cli==3.6.2",
    "rlang>=1.0.0",
    "requests==2.31.0",
    "-r other.txt"
  ), file.path(dir, "requirements.txt"))

  deps <- internal("rc_parse_requirements", dir)
  expect_named(deps, c("package", "version", "source"))
  expect_identical(deps$package, c("cli", "requests"))
  expect_identical(deps$version, c("3.6.2", "2.31.0"))
  expect_identical(unique(deps$source), "requirements")
})

test_that("poetry and uv locks are read from the package blocks", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  writeLines(c(
    "[[package]]",
    'name = "mcp"',
    'version = "1.29.0"',
    "",
    "[[package]]",
    'name = "wcmatch"',
    'version = "8.5.2"'
  ), file.path(dir, "poetry.lock"))
  writeLines(c(
    "[[package]]",
    'name = "urllib3"',
    'version = "2.0.7"'
  ), file.path(dir, "uv.lock"))

  poetry <- internal("rc_parse_toml_lock", file.path(dir, "poetry.lock"), "poetry.lock")
  expect_identical(poetry$package, c("mcp", "wcmatch"))
  expect_identical(poetry$version, c("1.29.0", "8.5.2"))

  uv <- internal("rc_parse_toml_lock", file.path(dir, "uv.lock"), "uv.lock")
  expect_identical(uv$package, "urllib3")
  expect_identical(uv$version, "2.0.7")
})

test_that("Pipfile.lock versions are read", {
  skip_if_not_installed("jsonlite")
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  writeLines(c(
    "{",
    '  "default": {',
    '    "flask": { "version": "==3.0.0" }',
    "  },",
    '  "develop": {}',
    "}"
  ), file.path(dir, "Pipfile.lock"))

  deps <- internal("rc_parse_pipfile", dir)
  expect_identical(deps$package, "flask")
  expect_identical(deps$version, "3.0.0")
})

test_that("rcanary_sca queries R and Python packages with their ecosystem", {
  dir <- tempfile("rcanary-sca")
  stopifnot(dir.create(dir))
  write_sca_description(dir)
  writeLines("mcp==1.29.0", file.path(dir, "requirements.txt"))
  seen <- new.env(parent = emptyenv())

  old <- options(rcanary.osv_query = function(pkgs) {
    seen$pkgs <- pkgs
    empty_findings_frame()
  })
  on.exit(options(old), add = TRUE)

  rcanary_sca(dir)
  expect_true(all(c("package", "version", "ecosystem") %in% names(seen$pkgs)))
  expect_identical(seen$pkgs$ecosystem[seen$pkgs$package == "mcp"], "PyPI")
  expect_identical(seen$pkgs$ecosystem[seen$pkgs$package == "cli"], "CRAN")
})
