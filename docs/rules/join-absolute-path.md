# RC6001: Improper Neutralization of Leading Special Elements

- **Rule:** `RC6001`
- **Slug:** `join-absolute-path`
- **CWE:** CWE-160
- **Severity:** error
- **Precision:** medium
- **Languages:** python, javascript, typescript, r

## What it reports

Taint: untrusted source (request data input$/req$, commandArgs,
Sys.getenv, readline; Python request.*/sys.argv; JS req.*; Java
getParameter) -> second or later argument of Python
os.path.join()/pathlib '/' operator, Node path.resolve(), Java
Paths.get(base).resolve(x), R fs::path_abs(x, start=), where a leading
'/' or drive letter discards the base; sanitizer:
basename/os.path.basename/check that the result startswith the base
after realpath Checked here: python, javascript, typescript, r.

## Reported

```
open(os.path.join(UPLOADS, request.args["f"]))
```

## Not reported

```
open(os.path.join(UPLOADS, secure_filename(request.args["f"])))
```

## Suppress it

Put `rkanary: ignore RC6001` in a comment on the line, or on the line above.

