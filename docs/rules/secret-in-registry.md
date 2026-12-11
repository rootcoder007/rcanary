# RC5040: Cleartext Storage in the Registry

- **Rule:** `RC5040`
- **Slug:** `secret-in-registry`
- **CWE:** CWE-314
- **Severity:** warning
- **Precision:** medium
- **Languages:** python, c, cpp, csharp

## What it reports

Registry write calls with secret-named data or value name:
RegSetValueEx/RegSetKeyValue (C),
Registry.SetValue/RegistryKey.SetValue (C#), winreg.SetValueEx
(Python), Set-ItemProperty HKCU:/HKLM: (PowerShell) where value name
or data identifier matches the secret regex. Checked here: python, c,
cpp, csharp.

## Reported

```
winreg.SetValueEx(k, "Password", 0, winreg.REG_SZ, pw)
```

## Not reported

```
winreg.SetValueEx(k, "Theme", 0, winreg.REG_SZ, theme)
```

## Suppress it

Put `rkanary: ignore RC5040` in a comment on the line, or on the line above.

