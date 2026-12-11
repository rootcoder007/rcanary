# RC7715: ASP.NET Misconfiguration: Creating Debug Binary

- **Rule:** `RC7715`
- **Slug:** `aspnet-debug-compilation`
- **CWE:** CWE-11
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

web.config <compilation> element with debug="true" (outside
Web.Debug.config transforms). Checked here: xml.

## Reported

```
<configuration><system.web><compilation debug="true" targetFramework="4.8"/></system.web></configuration>
```

## Not reported

```
<configuration><system.web><compilation debug="false" targetFramework="4.8"/></system.web></configuration>
```

## Suppress it

Put `rkanary: ignore RC7715` in a comment on the line, or on the line above.

