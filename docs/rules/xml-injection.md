# RC4006: XML Injection

- **Rule:** `RC4006`
- **Slug:** `xml-injection`
- **CWE:** CWE-91
- **Severity:** warning
- **Precision:** medium
- **Languages:** r

## What it reports

taint -> xml2::read_xml/read_html, XML::xmlParse/xmlTreeParse/htmlParse
arg 1 built by paste/sprintf/glue (string concatenation of markup +
tainted value) Checked here: r.

## Reported

```
read_xml(paste0('<q>', input$term, '</q>'))
```

## Not reported

```
doc <- xml_new_root("q"); xml_text(doc) <- input$term
```

## Suppress it

Put `rkanary: ignore RC4006` in a comment on the line, or on the line above.

