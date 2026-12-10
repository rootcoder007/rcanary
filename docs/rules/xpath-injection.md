# RC4153: Improper Neutralization of Data within XPath Expressions

- **Rule:** `RC4153`
- **Slug:** `xpath-injection`
- **CWE:** CWE-643
- **Severity:** error
- **Precision:** high
- **Languages:** r, python, java

## What it reports

taint: untrusted source -> XPath expression argument of R
xml2::xml_find_all/xml_find_first/xml_find_lgl,
XML::getNodeSet/xpathApply/xpathSApply; lxml .xpath()/etree.XPath;
Java XPath.evaluate/compile; libxml2
xmlXPathEvalExpression/xmlXPathEval; .NET
SelectNodes/SelectSingleNode; built by
paste/sprintf/glue/concatenation Checked here: r, python, java.

## Reported

```
xml_find_all(doc, paste0("//user[name='", req$args$u, "']"))
```

## Not reported

```
xml_find_all(doc, "//user")
```

## Suppress it

Put `rcanary: ignore RC4153` in a comment on the line, or on the line above.

