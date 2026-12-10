# RC6022: Return of Wrong Status Code

- **Rule:** `RC6022`
- **Slug:** `error-with-success-status`
- **CWE:** CWE-393
- **Severity:** warning
- **Precision:** medium
- **Languages:** javascript, typescript, python

## What it reports

HTTP handlers reporting errors with a success status: inside
catch/except/error branches, res.status(200)/res.json without
res.status(), Flask `return jsonify(error=...), 200` or bare return
with error body, Spring ResponseEntity.ok(...) in catch, Go
w.WriteHeader(http.StatusOK) after err != nil, plumber error branch
without res$status <- 4xx/5xx, PHP echo json_encode(['error'=>...])
without http_response_code Checked here: javascript, typescript,
python.

## Reported

```
catch (e) { res.json({ error: e.message }); }
```

## Not reported

```
catch (e) { res.status(500).json({ error: "internal error" }); }
```

## Suppress it

Put `rcanary: ignore RC6022` in a comment on the line, or on the line above.

