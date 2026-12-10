# RC6829: ASP.NET Misconfiguration: Improper Model Validation

- **Rule:** `RC6829`
- **Slug:** `aspnet-modelstate-unchecked`
- **CWE:** CWE-1174
- **Severity:** warning
- **Precision:** medium
- **Languages:** csharp

## What it reports

Controller action (public method in class deriving
Controller/ControllerBase or with [ApiController] absent) taking a
complex model parameter and not reading ModelState.IsValid before
using the model; model classes with no DataAnnotations. Checked here:
csharp.

## Reported

```
public IActionResult Save(User u){ db.Add(u); return Ok(); }
```

## Not reported

```
public IActionResult Save(User u){ if (!ModelState.IsValid) return BadRequest(); db.Add(u); return Ok(); }
```

## Suppress it

Put `rcanary: ignore RC6829` in a comment on the line, or on the line above.

