# RC4167: Exposed Dangerous Method or Function

- **Rule:** `RC4167`
- **Slug:** `exposed-dangerous-endpoint`
- **CWE:** CWE-749
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python

## What it reports

network-exposed endpoints whose handler passes a parameter to
eval/parse/system/source/file.remove/Sys.setenv: plumber #* @get/@post
functions, shiny observeEvent, Rserve.conf "remote enable" with eval
allowed and no "auth required", Python SimpleXMLRPCServer
register_function(os.system/eval) or register_instance with
allow_dotted_names=True, JSON-RPC methods exposing exec Checked here:
r, python.

## Reported

```
#* @post /run
function(code) eval(parse(text = code))
```

## Not reported

```
#* @post /run
function(model) run_model(match.arg(model, c("lm", "glm")))
```

## Suppress it

Put `rcanary: ignore RC4167` in a comment on the line, or on the line above.

