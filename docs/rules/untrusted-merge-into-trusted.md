# RC6015: Acceptance of Extraneous Untrusted Data With Trusted Data

- **Rule:** `RC6015`
- **Slug:** `untrusted-merge-into-trusted`
- **CWE:** CWE-349
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript, python, php

## What it reports

Request data merged wholesale into a trusted object: JS
Object.assign(cfg|user|session, req.body|req.query) or {...trusted,
...req.body}, lodash _.merge/_.defaultsDeep(trusted, req.body); Python
trusted.update(request.json|request.form|request.args),
model(**request.json); R modifyList(defaults, req$args|input); PHP
array_merge($trusted, $_POST); Ruby params.permit! / update(params)
Checked here: javascript, typescript, python, php.

## Reported

```
Object.assign(user, req.body); await user.save();
```

## Not reported

```
user.name = req.body.name; await user.save();
```

## Suppress it

Put `rcanary: ignore RC6015` in a comment on the line, or on the line above.

