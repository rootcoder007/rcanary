# RC6453: Use of Hibernate with HQL/SQL Query String Containing External Input

- **Rule:** `RC6453`
- **Slug:** `hibernate-hql-injection`
- **CWE:** CWE-564
- **Severity:** error
- **Precision:** high
- **Languages:** java, kotlin

## What it reports

Taint/AST: Session.createQuery/createSQLQuery/createNativeQuery,
EntityManager.createQuery/createNativeQuery, @Query(nativeQuery) whose
string argument is concatenation or String.format with non-literal
parts (request.getParameter etc. raise to error). Checked here: java,
kotlin.

## Reported

```
session.createQuery("from User where name = '" + name + "'")
```

## Not reported

```
session.createQuery("from User where name = :n").setParameter("n", name)
```

## Suppress it

Put `rkanary: ignore RC6453` in a comment on the line, or on the line above.

