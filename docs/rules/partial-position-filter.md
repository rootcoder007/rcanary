# RC4183: Only Filtering Special Elements at a Specified Location

- **Rule:** `RC4183`
- **Slug:** `partial-position-filter`
- **CWE:** CWE-795
- **Severity:** warning
- **Precision:** medium
- **Languages:** r, python

## What it reports

validator anchored at one end only (^ without $ or $ without ^) in
grepl/re.match/test guard, or startsWith()/endsWith()-only check of a
tainted URL/path/host before a sink Checked here: r, python.

## Reported

```
if (startsWith(u, "https://good.example")) GET(u)
```

## Not reported

```
if (identical(curl::curl_parse_url(u)$host, "good.example")) GET(u)
```

## Suppress it

Put `rcanary: ignore RC4183` in a comment on the line, or on the line above.

