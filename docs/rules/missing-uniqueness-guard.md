# RC4191: Improper Enforcement of a Single, Unique Action

- **Rule:** `RC4191`
- **Slug:** `missing-uniqueness-guard`
- **CWE:** CWE-837
- **Severity:** note
- **Precision:** low
- **Languages:** sql

## What it reports

handlers named redeem/vote/claim/transfer/apply_coupon doing DB
INSERT/UPDATE without a uniqueness guard (no UNIQUE constraint on the
target columns in schema files, no idempotency key, no
transaction/SELECT FOR UPDATE) Checked here: sql.

## Reported

```
CREATE TABLE votes (user_id INT, poll_id INT);
```

## Not reported

```
CREATE TABLE votes (user_id INT, poll_id INT, UNIQUE (user_id, poll_id));
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rkanary: ignore RC4191` in a comment on the line, or on the line above.

