# RC4009: Missing XML Validation

- **Rule:** `RC4009`
- **Slug:** `xml-unvalidated-parse`
- **CWE:** CWE-112
- **Severity:** note
- **Precision:** low
- **Languages:** r, python, java

## What it reports

untrusted XML parsed with no schema validation in the same function: R
xml2::read_xml/XML::xmlParse on tainted input without
xml2::xml_validate; Python lxml.etree.fromstring without
XMLSchema/parser schema; Java DocumentBuilder.parse without
setSchema/setValidating(true) Checked here: r, python, java.

## Reported

```
doc <- read_xml(req$body)
```

## Not reported

```
doc <- read_xml("config.xml")
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4009` in a comment on the line, or on the line above.

