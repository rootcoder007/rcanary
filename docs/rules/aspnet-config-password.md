# RC7717: ASP.NET Misconfiguration: Password in Configuration File

- **Rule:** `RC7717`
- **Slug:** `aspnet-config-password`
- **CWE:** CWE-13
- **Severity:** error
- **Precision:** high
- **Languages:** xml

## What it reports

connectionStrings/add@connectionString containing Password=/Pwd= with a
literal value, or appSettings key matching (?i)pass|secret|key with
non-empty literal value and no configProtectionProvider on the
section. Checked here: xml.

## Reported

```
<configuration><connectionStrings><add name="db" connectionString="Server=x;User Id=sa;Password=hunter2"/></connectionStrings></configuration>
```

## Not reported

```
<configuration><connectionStrings><add name="db" connectionString="Server=x;Integrated Security=true"/></connectionStrings></configuration>
```

## Suppress it

Put `rcanary: ignore RC7717` in a comment on the line, or on the line above.

