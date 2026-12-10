# RC4209: Inadequate Detection or Handling of Adversarial Input Perturbations in Automated Recognition Mechanism

- **Rule:** `RC4209`
- **Slug:** `ml-gated-security-decision`
- **CWE:** CWE-1039
- **Severity:** note
- **Precision:** low
- **Languages:** r, python

## What it reports

security/abuse decision gated directly on a model prediction
(predict()/model() output thresholded in if() guarding auth,
moderation or fraud sinks) with input taken from the request and no
validation/robustness check Checked here: r, python.

## Reported

```
if (predict(m, req$body$img) > 0.5) allow()
```

## Not reported

```
x <- validate_image(req$body$img); if (predict(m, x) > 0.5 && human_review_ok(x)) allow()
```

## Precision

This rule is a heuristic: it matches a pattern in one file (or names across files) and cannot see types, data flow or intent, so it will report some correct code and miss some defects. Treat a finding as a prompt for review.

## Suppress it

Put `rcanary: ignore RC4209` in a comment on the line, or on the line above.

