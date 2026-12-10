# RC4084: Asymmetric Resource Consumption (Amplification)

- **Rule:** `RC4084`
- **Slug:** `amplification`
- **CWE:** CWE-405
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, java

## What it reports

Aggregate of amplification children: decompression-bomb (CWE-409),
RC1016 redos (CWE-1333), tainted-allocation-size (CWE-400), XML entity
expansion (CWE-776: Python xml.etree/xml.dom.minidom/lxml with
resolve_entities/huge_tree on untrusted input instead of defusedxml;
Java DocumentBuilderFactory/SAXParserFactory without
disallow-doctype-decl/FEATURE_SECURE_PROCESSING; R
xml2::read_xml(options = "NOENT"/"HUGE"); PHP libxml LIBXML_NOENT)
Checked here: python, java.

## Reported

```
etree = lxml.etree.fromstring(body, lxml.etree.XMLParser(huge_tree=True))
```

## Not reported

```
etree = defusedxml.lxml.fromstring(body)
```

## Suppress it

Put `rcanary: ignore RC4084` in a comment on the line, or on the line above.

