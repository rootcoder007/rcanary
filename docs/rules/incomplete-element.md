# RC6002: Improper Handling of Incomplete Structural Elements

- **Rule:** `RC6002`
- **Slug:** `incomplete-element`
- **CWE:** CWE-238, CWE-239
- **Severity:** warning
- **Precision:** low
- **Languages:** r, python, javascript, typescript

## What it reports

Taint: network/request data -> structured parser (json.loads,
JSON.parse, jsonlite::fromJSON, xml2::read_xml,
ObjectMapper.readValue, encoding/json Unmarshal) whose result is then
indexed by key (x['k'], x$k, obj.k) with no presence check
(in/has/get/is.null/hasOwnProperty) on the path. Checked here: r,
python, javascript, typescript.

## Reported

```
uid <- jsonlite::fromJSON(body)$user$id
```

## Not reported

```
msg <- jsonlite::fromJSON(body); stopifnot(!is.null(msg$user$id)); uid <- msg$user$id
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC6002` in a comment on the line, or on the line above.

