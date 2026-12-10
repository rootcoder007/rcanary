# RC4057: Improper Handling of Undefined Parameters

- **Rule:** `RC4057`
- **Slug:** `mass-assignment-args`
- **CWE:** CWE-236
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python, javascript, typescript, php

## What it reports

Request parameters spread wholesale into a call or object: R do.call(f,
req$args)/do.call(f, input) /modifyList(obj, req$body); Python
f(**request.args)/Model(**request.json); JS Object.assign(user,
req.body)/{...req.body}; Rails/PHP mass assignment (params.permit!,
$model->fill($_POST)); undefined parameter names are accepted Checked
here: r, python, javascript, typescript, php.

## Reported

```
do.call(fit_model, req$args)
```

## Not reported

```
do.call(fit_model, req$args[c("formula", "data")])
```

## Suppress it

Put `rcanary: ignore RC4057` in a comment on the line, or on the line above.

