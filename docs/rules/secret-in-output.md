# RC4047: Generation of Error Message Containing Sensitive Information

- **Rule:** `RC4047`
- **Slug:** `secret-in-output`
- **CWE:** CWE-209, CWE-210, CWE-215
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

AST: stop()/warning()/message()/cat()/print()/sprintf() feeding them,
or condition objects (simpleError) whose arguments include an
identifier or Sys.getenv() name matching
(?i)pass(word|wd)?|secret|token|api_?key|private_?key|credential; plus
plumber/shiny handlers returning conditionMessage(e)/e$message in the
response body Checked here: r.

## Reported

```
stop("auth failed with key ", Sys.getenv("API_KEY"))
```

## Not reported

```
stop("auth failed; check the API_KEY environment variable")
```

## Suppress it

Put `rkanary: ignore RC4047` in a comment on the line, or on the line above.

