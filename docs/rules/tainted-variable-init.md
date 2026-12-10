# RC4096: External Initialization of Trusted Variables or Data Stores

- **Rule:** `RC4096`
- **Slug:** `tainted-variable-init`
- **CWE:** CWE-454
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, php, python

## What it reports

External input initialises variables/stores: R taint (request objects,
commandArgs, Sys.getenv, readline) -> name/value of
assign()/list2env()/Sys.setenv()/options()/makeActiveBinding()/env[[tainted]]
<-; PHP extract($_GET|$_POST|$_REQUEST), parse_str($q) without result
arg, $$name from input; Python
globals().update(request.*)/setattr(obj, request.*[k],
...)/vars().update; JS Object.assign(globalThis|process.env, req.body)
Checked here: r, php, python.

## Reported

```
extract($_POST);
```

## Not reported

```
$name = filter_input(INPUT_POST, 'name', FILTER_SANITIZE_SPECIAL_CHARS);
```

## Suppress it

Put `rcanary: ignore RC4096` in a comment on the line, or on the line above.

