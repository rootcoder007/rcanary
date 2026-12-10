# RC6016: Insufficient Type Distinction

- **Rule:** `RC6016`
- **Slug:** `loose-type-comparison`
- **CWE:** CWE-351, CWE-1024
- **Severity:** warning
- **Precision:** medium
- **Languages:** php, javascript, typescript

## What it reports

Loose comparison involving request data or secrets: JS ==/!= where one
side is req.body/req.query/req.params/JSON.parse output or a
token/hash/password name; PHP ==/!=/in_array without
strict=true/switch on user input compared to hash/token values
(magic-hash type juggling); also PHP strcmp() on user input (array ->
NULL) Checked here: php, javascript, typescript.

## Reported

```
if ($_POST['token'] == $stored_hash) login();
```

## Not reported

```
if (hash_equals($stored_hash, $_POST['token'])) login();
```

## Suppress it

Put `rcanary: ignore RC6016` in a comment on the line, or on the line above.

