# RC5094: Reachable Assertion

- **Rule:** `RC5094`
- **Slug:** `reachable-assert`
- **CWE:** CWE-617
- **Severity:** warning
- **Precision:** medium
- **Languages:** c, cpp, rust

## What it reports

C/C++ in an R package src/: assert() or abort() whose condition depends
on a .Call/.External entry-point SEXP argument or on read()/fread()
data (kills the R session; NDEBUG off by default); Rust
assert!/panic!/unwrap() on input in a function reachable from FFI or
request handlers; Python assert used for input validation (stripped
under -O) Checked here: c, cpp, rust.

## Reported

```
SEXP f(SEXP n) { assert(Rf_asInteger(n) > 0); return n; }
```

## Not reported

```
SEXP f(SEXP n) { if (Rf_asInteger(n) <= 0) Rf_error("n must be positive"); return n; }
```

## Suppress it

Put `rcanary: ignore RC5094` in a comment on the line, or on the line above.

