# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("SARIF carries the tool, rules and located results", {
  result <- scan_code(
    "cmd <- commandArgs(TRUE)",
    "system(cmd)"
  )
  sarif <- rcanary_sarif(result)
  expect_identical(sarif$version, "2.1.0")
  expect_identical(sarif$`$schema`,
                   "https://json.schemastore.org/sarif-2.1.0.json")

  run <- sarif$runs[[1L]]
  expect_identical(run$tool$driver$name, "rcanary")
  expect_length(run$tool$driver$rules, nrow(result$rules))
  expect_length(run$results, nrow(result$findings))

  found <- run$results[[1L]]
  expect_identical(found$ruleId, "RC1001")
  expect_identical(found$ruleIndex, 0L)
  expect_identical(found$level, "error")
  region <- found$locations[[1L]]$physicalLocation$region
  expect_identical(region$startLine, 2L)
  expect_gt(region$endColumn, region$startColumn)
  expect_identical(
    found$locations[[1L]]$physicalLocation$artifactLocation$uri,
    "test.R"
  )
})

test_that("security metadata is present for code scanning", {
  result <- scan_code("system(commandArgs(TRUE))")
  rule <- rcanary_sarif(result)$runs[[1L]]$tool$driver$rules[[1L]]
  expect_true("security" %in% rule$properties$tags)
  expect_true("external/cwe/cwe-78" %in% rule$properties$tags)
  expect_identical(rule$properties$`security-severity`, "9.8")
  expect_identical(rule$defaultConfiguration$level, "error")
})

test_that("fingerprints are stable across runs", {
  first <- scan_code("system(commandArgs(TRUE))")
  second <- scan_code("system(commandArgs(TRUE))")
  expect_identical(first$findings$fingerprint, second$findings$fingerprint)

  other <- scan_code(
    "system(commandArgs(TRUE))",
    "system('clean')"
  )
  expect_identical(other$findings$fingerprint[[1L]],
                   first$findings$fingerprint[[1L]])
})

test_that("the JSON writer emits valid JSON for the whole report", {
  skip_if_not_installed("jsonlite")
  result <- scan_code("system(commandArgs(TRUE))", "eval(parse(text = '1'))")
  text <- rc_to_json(rcanary_sarif(result))
  parsed <- jsonlite::fromJSON(text, simplifyVector = FALSE)
  expect_identical(parsed$version, "2.1.0")
  expect_length(parsed$runs[[1L]]$results, 2L)

  gitlab <- jsonlite::fromJSON(rc_to_json(rcanary_gitlab(result)),
                               simplifyVector = FALSE)
  expect_identical(gitlab$version, "15.0.0")
  expect_length(gitlab$vulnerabilities, 2L)
})

test_that("strings are escaped", {
  expect_identical(rc_json_string('a"b\\c'), '"a\\"b\\\\c"')
  expect_identical(rc_json_string("a\nb"), '"a\\nb"')
})

test_that("GitLab severity maps from the SARIF level", {
  result <- scan_code("setwd('/tmp')", name = "R/x.R")
  expect_identical(rcanary_gitlab(result)$vulnerabilities[[1L]]$severity, "Low")
})

test_that("GitHub annotations escape command characters", {
  result <- scan_code("system(commandArgs(TRUE))")
  text <- rcanary_annotations(result)
  expect_match(text, "^::error file=test\\.R,line=1,col=1")
  expect_match(text, "title=RC1001")
  expect_false(grepl("\n$", sub("\n$", "", text)))
})
