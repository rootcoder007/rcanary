# RC7716: ASP.NET Misconfiguration: Missing Custom Error Page

- **Rule:** `RC7716`
- **Slug:** `aspnet-custom-errors-off`
- **CWE:** CWE-12
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

web.config <customErrors mode="Off"> or no <customErrors>/<httpErrors
errorMode="Custom"> in system.web/system.webServer. Checked here: xml.

## Reported

```
<configuration><system.web><customErrors mode="Off"/></system.web></configuration>
```

## Not reported

```
<configuration><system.web><customErrors mode="RemoteOnly" defaultRedirect="/error"/></system.web></configuration>
```

## Suppress it

Put `rcanary: ignore RC7716` in a comment on the line, or on the line above.

