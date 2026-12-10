# RC6451: Improper Use of Validation Framework

- **Rule:** `RC6451`
- **Slug:** `validation-framework-bypassed`
- **CWE:** CWE-1173
- **Severity:** warning
- **Precision:** medium
- **Languages:** java, python

## What it reports

framework validation bypassed: Spring @RequestBody/@ModelAttribute
without @Valid/@Validated; Django form .cleaned_data/request.POST used
without is_valid(); Flask-WTForms data used without
validate_on_submit(); shiny input used in output/side effects without
req()/validate(need()); express handler without
celebrate/joi/express-validator on a router that uses it elsewhere
Checked here: java, python.

## Reported

```
@PostMapping void add(@RequestBody User u) { repo.save(u); }
```

## Not reported

```
@PostMapping void add(@Valid @RequestBody User u) { repo.save(u); }
```

## Suppress it

Put `rcanary: ignore RC6451` in a comment on the line, or on the line above.

