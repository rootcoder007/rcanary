# RC7009: Struts: Validator Turned Off

- **Rule:** `RC7009`
- **Slug:** `struts-validator-off`
- **CWE:** CWE-109
- **Severity:** warning
- **Precision:** high
- **Languages:** xml, java

## What it reports

<action ... validate="false">, or ActionForm.validate() that returns
null without checks Checked here: xml, java.

## Reported

```
<struts-config><action-mappings><action path="/pay" name="payForm" validate="false"/></action-mappings></struts-config>
```

## Not reported

```
<struts-config><action-mappings><action path="/pay" name="payForm" validate="true"/></action-mappings></struts-config>
```

## Suppress it

Put `rcanary: ignore RC7009` in a comment on the line, or on the line above.

