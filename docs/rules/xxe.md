# RC4144: Improper Restriction of XML External Entity Reference

- **Rule:** `RC4144`
- **Slug:** `xxe`
- **CWE:** CWE-611, CWE-827
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, java, php, c, cpp

## What it reports

XML parse with entity substitution or external DTD loading on: R
xml2::read_xml/read_html(options containing "NOENT" or "DTDLOAD"),
XML::xmlParse/xmlTreeParse(replaceEntities = TRUE); C libxml2
xmlReadMemory/xmlCtxtRead*/xmlParseFile with
XML_PARSE_NOENT|XML_PARSE_DTDLOAD or xmlSubstituteEntitiesDefault(1);
Python lxml XMLParser(resolve_entities=True) or xml.sax/pulldom
without defusedxml; Java
DocumentBuilderFactory/SAXParserFactory/XMLInputFactory without
disallow-doctype-decl feature; PHP LIBXML_NOENT or
libxml_disable_entity_loader(false) Checked here: r, python, java,
php, c, cpp.

## Reported

```
xml2::read_xml(body, options = c("NOENT", "DTDLOAD"))
```

## Not reported

```
xml2::read_xml(body)
```

## Suppress it

Put `rcanary: ignore RC4144` in a comment on the line, or on the line above.

