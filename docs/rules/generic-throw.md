# RC5059: Declaration of Throws for Generic Exception

- **Rule:** `RC5059`
- **Slug:** `generic-throw`
- **CWE:** CWE-397
- **Severity:** note
- **Precision:** high
- **Languages:** cpp

## What it reports

C++: throw of a non-class value (string literal, int) or of bare
std::exception()/std::runtime_error with no derived type in a library
that defines its own exception classes; dynamic exception spec
throw(...) ; R stop("msg") is idiomatic and not flagged Checked here:
cpp.

## Reported

```
throw "parse failed";
```

## Not reported

```
throw parse_error("parse failed at offset " + std::to_string(off));
```

## Suppress it

Put `rcanary: ignore RC5059` in a comment on the line, or on the line above.

