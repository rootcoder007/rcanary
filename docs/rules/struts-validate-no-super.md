# RC6401: Struts: Incomplete validate() Method Definition

- **Rule:** `RC6401`
- **Slug:** `struts-validate-no-super`
- **CWE:** CWE-103
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

class extending ValidatorForm/ValidatorActionForm overrides
validate(ActionMapping, HttpServletRequest) without calling
super.validate( Checked here: java.

## Reported

```
public ActionErrors validate(ActionMapping m, HttpServletRequest r) { return check(r); }
```

## Not reported

```
public ActionErrors validate(ActionMapping m, HttpServletRequest r) { ActionErrors e = super.validate(m, r); return e; }
```

## Suppress it

Put `rcanary: ignore RC6401` in a comment on the line, or on the line above.

