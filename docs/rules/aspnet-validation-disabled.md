# RC7718: ASP.NET Misconfiguration: Not Using Input Validation Framework

- **Rule:** `RC7718`
- **Slug:** `aspnet-validation-disabled`
- **CWE:** CWE-554
- **Severity:** warning
- **Precision:** high
- **Languages:** xml, csharp

## What it reports

web.config <pages validateRequest="false"> or <httpRuntime
requestValidationMode="2.0">; .aspx @Page ValidateRequest="false"; C#
[ValidateInput(false)] / [AllowHtml] attributes. Checked here: xml,
csharp.

## Reported

```
<configuration><system.web><pages validateRequest="false"/></system.web></configuration>
```

## Not reported

```
<configuration><system.web><pages validateRequest="true"/></system.web></configuration>
```

## Suppress it

Put `rkanary: ignore RC7718` in a comment on the line, or on the line above.

