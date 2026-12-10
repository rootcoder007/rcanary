# RC4176: Improper Restriction of Recursive Entity References in DTDs

- **Rule:** `RC4176`
- **Slug:** `xml-entity-expansion`
- **CWE:** CWE-776
- **Severity:** error
- **Precision:** medium
- **Languages:** r, c, cpp, python

## What it reports

entity substitution enabled on untrusted XML: xml2::read_xml(options
includes NOENT/HUGE), XML::xmlParse(replaceEntities=TRUE); libxml2
XML_PARSE_NOENT/XML_PARSE_HUGE or xmlSubstituteEntitiesDefault(1);
Python xml.etree/minidom/lxml resolve_entities=True instead of
defusedxml; Java DocumentBuilderFactory without disallow-doctype-decl;
.xml/.dtd files with nested <!ENTITY references Checked here: r, c,
cpp, python.

## Reported

```
xml2::read_xml(req$body, options = "NOENT")
```

## Not reported

```
xml2::read_xml(req$body)
```

## Suppress it

Put `rcanary: ignore RC4176` in a comment on the line, or on the line above.

