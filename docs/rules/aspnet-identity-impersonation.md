# RC7719: ASP.NET Misconfiguration: Use of Identity Impersonation

- **Rule:** `RC7719`
- **Slug:** `aspnet-identity-impersonation`
- **CWE:** CWE-556
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

web.config <identity impersonate="true"> (worse with userName/password
attributes); IIS applicationHost <anonymousAuthentication
userName=...> set to a privileged account. Checked here: xml.

## Reported

```
<configuration><system.web><identity impersonate="true" userName="DOMAIN\admin" password="x"/></system.web></configuration>
```

## Not reported

```
<configuration><system.web><identity impersonate="false"/></system.web></configuration>
```

## Suppress it

Put `rkanary: ignore RC7719` in a comment on the line, or on the line above.

