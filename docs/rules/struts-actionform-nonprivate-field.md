# RC6440: Struts: Non-private Field in ActionForm Class

- **Rule:** `RC6440`
- **Slug:** `struts-actionform-nonprivate-field`
- **CWE:** CWE-608
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

class extending org.apache.struts.action.ActionForm (or ValidatorForm,
DynaActionForm subclasses) declares a field that is not private
Checked here: java.

## Reported

```
public class LoginForm extends ActionForm { public String password; }
```

## Not reported

```
public class LoginForm extends ActionForm { private String password; }
```

## Suppress it

Put `rcanary: ignore RC6440` in a comment on the line, or on the line above.

