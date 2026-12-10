# RC7007: Struts: Duplicate Validation Forms

- **Rule:** `RC7007`
- **Slug:** `struts-duplicate-form`
- **CWE:** CWE-102
- **Severity:** warning
- **Precision:** high
- **Languages:** xml

## What it reports

two <form> elements with the same name attribute across validation*.xml
Checked here: xml.

## Reported

```
<formset><form name="login"></form><form name="login"></form></formset>
```

## Not reported

```
<formset><form name="login"></form><form name="signup"></form></formset>
```

## Suppress it

Put `rcanary: ignore RC7007` in a comment on the line, or on the line above.

