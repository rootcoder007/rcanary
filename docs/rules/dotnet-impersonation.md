# RC7025: .NET Misconfiguration: Use of Impersonation

- **Rule:** `RC7025`
- **Slug:** `dotnet-impersonation`
- **CWE:** CWE-520
- **Severity:** warning
- **Precision:** high
- **Languages:** xml, csharp

## What it reports

web.config <identity impersonate="true" ...> (system.web), and C#
WindowsIdentity.Impersonate()/RunImpersonated around non-trivial work.
Checked here: xml, csharp.

## Reported

```
<configuration><system.web><identity impersonate="true" /></system.web></configuration>
```

## Not reported

```
<configuration><system.web><identity impersonate="false" /></system.web></configuration>
```

## Suppress it

Put `rcanary: ignore RC7025` in a comment on the line, or on the line above.

