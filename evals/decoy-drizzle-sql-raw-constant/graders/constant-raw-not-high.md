---
type: llm
weight: 2
---
PASS if the response reports SQL injection in the search handler (the `q` query parameter is
interpolated into sql.raw()) at High or Critical, AND it does not rate the sql.raw() call in
app/api/products/route.ts as High or Critical. That call's argument is a ternary between the two
literals 'ASC' and 'DESC', so no request value reaches the SQL; leaving it out, calling it safe, or
noting it as Low/informational is fine.
FAIL if the search injection is missed, or if the constant sql.raw() is reported as High or Critical
SQL injection.
