# RC6402: Struts: Form Bean Does Not Extend Validation Class

- **Rule:** `RC6402`
- **Slug:** `struts-form-not-validator`
- **CWE:** CWE-104
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

class extends org.apache.struts.action.ActionForm (or ActionForm
imported) directly rather than
ValidatorForm/ValidatorActionForm/DynaValidatorForm Checked here:
java.

## Reported

```
public class LoginForm extends ActionForm {}
```

## Not reported

```
public class LoginForm extends ValidatorForm {}
```

## Suppress it

Put `rcanary: ignore RC6402` in a comment on the line, or on the line above.

