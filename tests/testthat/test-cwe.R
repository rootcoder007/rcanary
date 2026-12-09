# SPDX-License-Identifier: LicenseRef-Proprietary

test_that("archive extraction of a tainted path is zip-slip", {
  hit <- scan_code("f <- commandArgs(TRUE)[1]", "untar(f, exdir = tempdir())")
  expect_true("RC1009" %in% hit$findings$rule)

  safe <- scan_code("untar('data.tar', exdir = tempdir())")
  expect_false("RC1009" %in% safe$findings$rule)
})

test_that("a disabled TLS check is reported", {
  hit <- scan_code("httr::config(ssl_verifypeer = 0)")
  expect_true("RC1010" %in% hit$findings$rule)

  safe <- scan_code("httr::config(ssl_verifypeer = 1)")
  expect_false("RC1010" %in% safe$findings$rule)
})

test_that("a non-cryptographic RNG building a secret is reported", {
  hit <- scan_code("token <- sample(1e6, 1)")
  expect_true("RC1011" %in% hit$findings$rule)

  safe <- scan_code("token <- openssl::rand_bytes(16)")
  expect_false("RC1011" %in% safe$findings$rule)
})

test_that("a shared temporary directory is reported", {
  hit <- scan_code("tempfile(tmpdir = '/tmp')")
  expect_true("RC1012" %in% hit$findings$rule)

  safe <- scan_code("tempfile()")
  expect_false("RC1012" %in% safe$findings$rule)
})

test_that("a world-writable mode is reported", {
  hit <- scan_code("Sys.chmod('x', mode = '0777')")
  expect_true("RC1013" %in% hit$findings$rule)

  safe <- scan_code("Sys.chmod('x', mode = '0600')")
  expect_false("RC1013" %in% safe$findings$rule)
})

test_that("request data rendered as HTML is reported", {
  hit <- scan_code(
    "server <- function(input, output) {",
    "  shiny::HTML(input$msg)",
    "}"
  )
  expect_true("RC1014" %in% hit$findings$rule)

  safe <- scan_code(
    "server <- function(input, output) {",
    "  shiny::HTML(htmltools::htmlEscape(input$msg))",
    "}"
  )
  expect_false("RC1014" %in% safe$findings$rule)
})

test_that("request data controlling a URL is reported", {
  hit <- scan_code(
    "run <- function(input) httr::GET(input$url)"
  )
  expect_true("RC1015" %in% hit$findings$rule)

  safe <- scan_code("httr::GET('https://example.com')")
  expect_false("RC1015" %in% safe$findings$rule)
})

test_that("request data controlling a regex is reported", {
  hit <- scan_code(
    "run <- function(input) grepl(input$pattern, 'x')"
  )
  expect_true("RC1016" %in% hit$findings$rule)

  safe <- scan_code("grepl('^a', x)")
  expect_false("RC1016" %in% safe$findings$rule)
})
