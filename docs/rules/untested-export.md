# RC7506: Expected Behavior Violation

- **Rule:** `RC7506`
- **Slug:** `untested-export`
- **CWE:** CWE-440
- **Severity:** note
- **Precision:** low
- **Languages:** repo

## What it reports

Specified behaviour not verified: exported/public functions (NAMESPACE
export(), __all__/public module functions, package.json exports, Go
exported identifiers) with no reference from any test file
(tests/testthat, tests/, *_test.go, *.test.js); documented
@return/@throws/Raises sections with no test asserting the error
(expect_error/pytest.raises) for that function Checked here: repo.

## Reported

```
==> NAMESPACE <==
export(verify_signature)
==> tests/testthat/test-a.R <==
test_that("x", expect_true(TRUE))
```

## Not reported

```
==> NAMESPACE <==
export(verify_signature)
==> tests/testthat/test-a.R <==
test_that("x", expect_true(verify_signature(sig)))
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC7506` in a comment on the line, or on the line above.

