# RC7008: Struts: Plug-in Framework not in Use

- **Rule:** `RC7008`
- **Slug:** `struts-no-validator-plugin`
- **CWE:** CWE-106
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

struts-config.xml present without <plug-in
className="org.apache.struts.validator.ValidatorPlugIn"> Checked here:
xml.

## Reported

```
<struts-config><action-mappings/></struts-config>
```

## Not reported

```
<struts-config><plug-in className="org.apache.struts.validator.ValidatorPlugIn"/></struts-config>
```

## Suppress it

Put `rcanary: ignore RC7008` in a comment on the line, or on the line above.

