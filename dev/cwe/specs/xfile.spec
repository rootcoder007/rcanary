# Whole-repository rules (detector kind `xfile`, R/xfile.R). Examples hold
# several files, each introduced by a `==> path <==` line.
family: xfile
base: 7500

@ undocumented-env-var lang=r precision=low profile=quality
repo xfile undocumented-env-var
bad: ==> R/a.R <==¶key <- Sys.getenv("APP_KEY")¶==> README.md <==¶# app
good: ==> R/a.R <==¶key <- Sys.getenv("APP_KEY")¶==> README.md <==¶Set APP_KEY to the API key.

@ circular-dependency lang=c profile=quality
repo xfile include-cycle
bad: ==> src/a.h <==¶#include "b.h"¶==> src/b.h <==¶#include "a.h"
good: ==> src/a.h <==¶#include "b.h"¶==> src/b.h <==¶int b(void);

@ layer-count-metric lang=python precision=low profile=quality
repo xfile layer-depth
bad: ==> m1.py <==¶import m2¶==> m2.py <==¶import m3¶==> m3.py <==¶import m4¶==> m4.py <==¶import m5¶==> m5.py <==¶import m6¶==> m6.py <==¶import m7¶==> m7.py <==¶import m8¶==> m8.py <==¶import m9¶==> m9.py <==¶import m10¶==> m10.py <==¶x = 1
good: ==> m1.py <==¶import m2¶==> m2.py <==¶x = 1

@ doc-references-missing-symbol lang=r profile=quality
repo xfile doc-missing-symbol
bad: ==> DESCRIPTION <==¶Package: demo¶==> NAMESPACE <==¶export(fit)¶==> R/fit.R <==¶fit <- function(x) x¶==> README.md <==¶Call `demo::fit_em(x)`.
good: ==> DESCRIPTION <==¶Package: demo¶==> NAMESPACE <==¶export(fit)¶==> R/fit.R <==¶fit <- function(x) x¶==> README.md <==¶Call `demo::fit(x)`.

@ undocumented-callable lang=r profile=quality
repo xfile undocumented-export
bad: ==> NAMESPACE <==¶export(fit)¶==> man/other.Rd <==¶\name{other}¶\alias{other}
good: ==> NAMESPACE <==¶export(fit)¶==> man/fit.Rd <==¶\name{fit}¶\alias{fit}

@ untested-export lang=r precision=low profile=quality
repo xfile untested-export
bad: ==> NAMESPACE <==¶export(verify_signature)¶==> tests/testthat/test-a.R <==¶test_that("x", expect_true(TRUE))
good: ==> NAMESPACE <==¶export(verify_signature)¶==> tests/testthat/test-a.R <==¶test_that("x", expect_true(verify_signature(sig)))

@ scattered-platform-code lang=r precision=low profile=quality
repo xfile scattered-platform-code
bad: ==> R/a.R <==¶if (.Platform$OS.type == "windows") 1¶==> R/b.R <==¶if (.Platform$OS.type == "windows") 1¶==> R/c.R <==¶if (.Platform$OS.type == "windows") 1¶==> R/d.R <==¶if (.Platform$OS.type == "windows") 1
good: ==> R/platform.R <==¶is_windows <- function() .Platform$OS.type == "windows"¶==> R/a.R <==¶if (is_windows()) 1

@ scattered-constants lang=c precision=low profile=quality
repo xfile scattered-constants
bad: ==> src/a.c <==¶#define MAX_ROWS 1000¶==> src/b.c <==¶#define MAX_COLS 100¶==> src/c.c <==¶#define MAX_LEN 10¶==> src/d.c <==¶#define MAX_DEPTH 5
good: ==> src/const.h <==¶#define MAX_ROWS 1000¶==> src/a.c <==¶#include "const.h"

@ too-many-subclasses lang=r precision=low profile=quality
repo xfile too-many-subclasses
bad: ==> R/classes.R <==¶setClass("A1", contains = "Base")¶setClass("A2", contains = "Base")¶setClass("A3", contains = "Base")¶setClass("A4", contains = "Base")¶setClass("A5", contains = "Base")¶setClass("A6", contains = "Base")¶setClass("A7", contains = "Base")¶setClass("A8", contains = "Base")¶setClass("A9", contains = "Base")¶setClass("A10", contains = "Base")¶setClass("A11", contains = "Base")
good: ==> R/classes.R <==¶setClass("A1", contains = "Base")¶setClass("A2", contains = "Base")

@ deep-inheritance lang=java profile=quality
repo xfile deep-inheritance
bad: ==> A.java <==¶class B extends A {}¶class C extends B {}¶class D extends C {}¶class E extends D {}¶class F extends E {}¶class G extends F {}
good: ==> A.java <==¶class B extends A {}¶class C extends B {}

@ data-access-bypasses-manager lang=r precision=low profile=quality
repo xfile data-access-outside-manager
bad: ==> R/db.R <==¶orders <- function(con) DBI::dbGetQuery(con, "SELECT * FROM orders")¶==> R/report.R <==¶x <- DBI::dbGetQuery(con, "SELECT * FROM orders")
good: ==> R/db.R <==¶orders <- function(con) DBI::dbGetQuery(con, "SELECT * FROM orders")¶==> R/report.R <==¶x <- orders(con)

@ shared-callable-across-layers lang=r precision=low profile=quality
repo xfile shared-callable-across-layers
bad: ==> utils/fmt.R <==¶fmt_row <- function(x) x¶==> ui/app.R <==¶fmt_row(1)¶==> db/query.R <==¶fmt_row(2)
good: ==> utils/fmt.R <==¶fmt_row <- function(x) x¶==> ui/app.R <==¶fmt_row(1)

@ call-arity-mismatch lang=r also=CWE-685
repo xfile call-arity
bad: ==> R/fit.R <==¶fit <- function(x, y, w) .Call(C_fit, x, y, w)¶==> src/init.c <==¶static const R_CallMethodDef calls[] = { {"C_fit", (DL_FUNC) &fit, 2}, {NULL, NULL, 0} };
good: ==> R/fit.R <==¶fit <- function(x, y) .Call(C_fit, x, y)¶==> src/init.c <==¶static const R_CallMethodDef calls[] = { {"C_fit", (DL_FUNC) &fit, 2}, {NULL, NULL, 0} };

@ struts-field-no-validator lang=java also=CWE-107,CWE-108,CWE-110
repo xfile struts-cross
bad: ==> LoginForm.java <==¶public class LoginForm extends ValidatorForm { private String email; public void setEmail(String e) { email = e; } }¶==> WEB-INF/validation.xml <==¶<form-validation><formset><form name="loginForm"><field property="user" depends="required"/></form></formset></form-validation>¶==> WEB-INF/struts-config.xml <==¶<struts-config><form-beans><form-bean name="loginForm" type="LoginForm"/></form-beans><action-mappings><action path="/login" name="loginForm"/></action-mappings></struts-config>
good: ==> LoginForm.java <==¶public class LoginForm extends ValidatorForm { private String email; public void setEmail(String e) { email = e; } }¶==> WEB-INF/validation.xml <==¶<form-validation><formset><form name="loginForm"><field property="email" depends="required"/></form></formset></form-validation>¶==> WEB-INF/struts-config.xml <==¶<struts-config><form-beans><form-bean name="loginForm" type="LoginForm"/></form-beans><action-mappings><action path="/login" name="loginForm"/></action-mappings></struts-config>
