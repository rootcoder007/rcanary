# RC6004: Incorrect User Management

- **Rule:** `RC6004`
- **Slug:** `user-management`
- **CWE:** CWE-286
- **Severity:** warning
- **Precision:** low
- **Languages:** python, javascript, typescript

## What it reports

User CRUD without lifecycle: user-creation code (create_user, INSERT
INTO users) where role/is_admin/is_superuser is copied from request
data (mass assignment), or user deletion that leaves sessions/tokens
(no session delete in the same handler). Checked here: python,
javascript, typescript.

## Reported

```
User.objects.create(**request.POST)
```

## Not reported

```
User.objects.create(username=request.POST["username"])
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC6004` in a comment on the line, or on the line above.

