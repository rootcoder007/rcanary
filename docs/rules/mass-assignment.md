# RC4198: Improperly Controlled Modification of Dynamically-Determined Object Attributes

- **Rule:** `RC4198`
- **Slug:** `mass-assignment`
- **CWE:** CWE-915
- **Severity:** error
- **Precision:** medium
- **Languages:** r, python, csharp

## What it reports

request object merged into a model/record wholesale: modifyList(obj,
req$body), obj[names(req$body)] <- req$body,
dbAppendTable/dbWriteTable of as.data.frame(req$body), R6 fields set
in a loop over request names; Python Model(**request.json); Rails
params.permit!; Laravel $guarded = [] Checked here: r, python, csharp.

## Reported

```
user <- modifyList(user, req$body)
```

## Not reported

```
user$name <- req$body$name
```

## Suppress it

Put `rkanary: ignore RC4198` in a comment on the line, or on the line above.

