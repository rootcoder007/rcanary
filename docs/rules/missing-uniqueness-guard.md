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

## Suppress it

Put `rcanary: ignore RC4191` in a comment on the line, or on the line above.

