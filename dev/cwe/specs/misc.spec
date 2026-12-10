# C++, PHP, Go, C#, shell and SQL rules.
family: misc
base: 6800

@ shell-unquoted-expansion lang=bash
bash rc (?m)^\s*(?:rm|cp|mv|cat|chmod|chown|mkdir|ln|tar|cd)\b[^\n#]*?(?<!["'=\w])\$\{?\w+\}?
bad: rm -rf $BUILD_DIR/tmp
good: rm -rf "$BUILD_DIR/tmp"

@ unverified-download-checksum lang=bash
bash,dockerfile rc \b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b
bash,dockerfile rc (?s)\b(?:curl|wget)\b[^\n]*\s-[oO]\s*(\S+)[^\n]*\n(?:(?!sha256sum|shasum|gpg).)*?\b(?:tar\s+\S*x\S*\s+\S*\1|sh\s+\1|bash\s+\1|chmod\s+\+x\s+\1)
yaml re \brun:[^\n]*\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b
bad: curl -fsSL https://x.example/install.sh | sh
good: curl -fsSL -o install.sh https://x.example/install.sh && echo "abc  install.sh" | sha256sum -c && sh install.sh

@ error-not-reported lang=go
go rc \bif\s+err\s*!=\s*nil\s*\{\s*return\s+(?:\w+\s*,\s*)?nil\s*\}
python rc (?m)^\s*except(?:\s+Exception)?\s*:\s*\n\s+return\s+(?:None|True|0|\[\])\s*$
java rc \bcatch\s*\([^)]*\)\s*\{\s*return\s+(?:true|null|0)\s*;\s*\}
bad: if err != nil { return cfg, nil }
good: if err != nil { return cfg, fmt.Errorf("load: %w", err) }

@ unlocked-shared-write lang=go
go rc \bgo\s+func\s*\(\s*\)\s*\{[^}]*\b\w+\s*\[[^\]]*\]\s*(?:\+\+|--|\+=|=(?!=)) !! sync\.(?:Mutex|RWMutex|Map)|atomic\.
python rc \bthreading\.Thread\s*\(\s*target\s*=\s*\w+ && \bglobal\s+\w+ !! threading\.Lock|\bwith\s+\w*lock
bad: go func() { counts[k]++ }()
good: go func() { mu.Lock(); counts[k]++; mu.Unlock() }()¶var mu sync.Mutex

@ activex-dangerous-method lang=cpp
cpp rc \bSTDMETHODIMP\s+\w+::\w+\s*\(\s*BSTR\s+(\w+)[^)]*\)\s*\{[^}]*\b(?:WinExec|ShellExecute\w*|CreateProcess\w*|URLDownloadToFile\w*|RegSetValue\w*|CreateFile\w*)\s*\([^;]*\b\1\b
bad: STDMETHODIMP CCtl::Run(BSTR cmd) { WinExec(_bstr_t(cmd), SW_HIDE); return S_OK; }
good: STDMETHODIMP CCtl::Run(BSTR cmd) { return E_NOTIMPL; }

@ variable-extraction lang=r
r rc \blist2env\s*\(\s*(?:req|request|input)\$?\w*\s*,\s*envir\s*=\s*(?:environment|globalenv)\s*\(
php rc \bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES)\s*\)
php rc \bparse_str\s*\(\s*[^,()]+\)
python rc \b(?:globals|locals)\s*\(\s*\)\s*\.update\s*\(
bad: list2env(req$args, envir = environment())
good: n <- req$args$n; q <- req$args$q

@ activex-safe-for-scripting lang=text file=control.rgs
text,ini,xml raw (?i)\{7DD9580[12]-9882-11CF-9FA9-00AA006C42C4\}
bad: ForceRemove {7DD95801-9882-11CF-9FA9-00AA006C42C4}
good: ForceRemove {00000000-0000-0000-0000-000000000000}

@ execution-after-redirect lang=php
php rc \bheader\s*\(\s*"\s*"\s*\)\s*;(?!\s*(?:exit|die)\b)\s*\}?\s*\w && header\s*\(\s*["']Location:
php re \bheader\s*\(\s*["']Location:[^)]*\)\s*;\s*\}\s*(?!exit|die)\w
java rc \bsendRedirect\s*\([^)]*\)\s*;\s*\}\s*(?!return)\w
ruby rc \bredirect_to\b[^\n]*\n\s*(?!return|end)\w
bad: if (!$auth) { header("Location: /login"); } delete_user($id);
good: if (!$auth) { header("Location: /login"); exit; } delete_user($id);

@ longjmp-over-cpp-destructors lang=cpp
cpp rc (?s)\bstd::(?:vector|string|map|unique_ptr|shared_ptr)\b[^;]*;[^{}]*?\b(?:Rf_error|Rf_errorcall|R_CheckUserInterrupt)\s*\(
bad: void f(int n) { std::vector<double> v(n); if (n < 1) Rf_error("bad n"); }
good: void f(int n) { if (n < 1) Rf_error("bad n"); std::vector<double> v(n); }

@ public-sensitive-field lang=cpp
cpp rc \bpublic\s*:[^{}]*?\b[\w:<>]+\s+\w*(?i:password|secret|key|token|pin|balance|isadmin|privilege)\w*\s*;
csharp,java rc \bpublic\s+(?!static\b|const\b|readonly\b|final\b)\w+\s+\w*(?i:password|secret|token|pin|balance|isadmin)\w*\s*[;=]
r rc \bR6Class\s*\([^)]*public\s*=\s*list\s*\([^)]*\b\w*(?i:password|secret|token|key)\w*\s*=
bad: class Session { public: std::string token; };
good: class Session { private: std::string token; };

@ static-mutable-member lang=cpp profile=quality
cpp rc \bclass\s+\w+\s*\{[^{}]*\bstatic\s+(?!const\b|constexpr\b)(?:int|long|double|bool|std::\w+|char\s*\*)\s+\w+\s*;
java,csharp rc \bclass\s+\w+[^{]*\{[^{}]*\b(?:public|protected)\s+static\s+(?!final\b|readonly\b)(?:int|long|double|boolean|bool|String|string)\s+\w+\s*[;=]
bad: class Cfg { public: static int level; };
good: class Cfg { public: static const int level = 1; };

@ destructor-not-virtual lang=cpp also=CWE-1079,CWE-1087
cpp rc \bstruct\s+\w+\s*\{[^{}]*\bvirtual\s+(?!~)\w[^{}]*?(?<!virtual\s)~\w+\s*\(\s*\)\s*;
cpp rc \bclass\s+\w+\s*\{[^{}]*\bvirtual\s+(?!~)\w[^{}]*?public\s*:[^{}]*?(?<!virtual\s)~\w+\s*\(\s*\)\s*;
cpp rc (?s)\bclass\s+(\w+)\s*\{\s*public\s*:\s*~\1\s*\(\s*\)\s*;.*?\b(?:class|struct)\s+\w+\s*:\s*public\s+\1\b
bad: struct Shape { virtual double area(); ~Shape(); };
good: struct Shape { virtual double area(); virtual ~Shape(); };

@ sql-excessive-joins lang=r profile=quality
r,python,java,sql re (?i)(?:\bJOIN\b[^;"']*){6}
bad: dbGetQuery(con, "SELECT * FROM a JOIN b ON a.id = b.id JOIN c ON c.id = b.id JOIN d ON d.id = c.id JOIN e ON e.id = d.id JOIN f ON f.id = e.id JOIN g ON g.id = f.id")
good: dbGetQuery(con, "SELECT * FROM a JOIN b ON a.id = b.id")

@ multiple-concrete-inheritance lang=cpp precision=low profile=quality
cpp rc \b(?:class|struct)\s+\w+\s*:\s*public\s+\w+\s*,\s*public\s+\w+\s*\{
python rc (?m)^class\s+\w+\s*\(\s*(?!\w*(?:Mixin|ABC|Protocol)\b)\w+\s*,\s*(?!\w*(?:Mixin|ABC|Protocol)\b)\w+\s*\)\s*:
bad: class D : public Socket, public Logger { };
good: class D : public Socket { Logger log; };

@ parent-refs-child lang=cpp profile=quality
cpp,java rc (?s)\bclass\s+(\w+)\s*\{(?:(?!\bclass\b)[^}])*?\b(\w+)\s*\*?\s*\w+\s*\([^)]*\)\s*;.*?\bclass\s+\2\s*(?::\s*public\s+|extends\s+)\1\b
bad: class Shape { Circle *asCircle(); }; class Circle : public Shape {};
good: class Shape { virtual double area(); }; class Circle : public Shape {};

@ sql-nonsargable-predicate lang=sql profile=quality
sql,r,python,java re (?i)\bWHERE\s+(?:LOWER|UPPER|CAST|TRIM|DATE|YEAR)\s*\(\s*\w+
sql,r,python,java re (?i)\bLIKE\s+'%
bad: SELECT * FROM users WHERE LOWER(email) = ?;
good: SELECT * FROM users WHERE email_lower = ?;

@ delete-this lang=cpp
cpp q (delete_expression (this)) @hit
bad: void Obj::release() { delete this; }
good: void Obj::release() { refcount--; }

@ sql-unbounded-range-scan lang=sql precision=low profile=quality
sql,r,python,java re (?i)\bSELECT\s+\*\s+FROM\s+\w+\s+WHERE\s+\w+\s*(?:>|<|BETWEEN)\s*[^;"']*(?:;|["'])(?<!LIMIT\s\d{1,9};)
bad: SELECT * FROM events WHERE ts > ?;
good: SELECT id FROM events WHERE ts > ? ORDER BY ts LIMIT 100;

@ pointer-member-no-copy-control lang=cpp
cpp rc \bclass\s+(\w+)\s*\{[^{}]*\b\w+\s*\*\s*\w+\s*;[^{}]*~\1\s*\(\s*\)\s*\{\s*delete(?:\s*\[\s*\])?\s+\w+\s*;\s*\}[^{}]*\} !! \(\s*const\s+\w+\s*&\s*\w*\s*\)
bad: class Buf { char *p; public: ~Buf() { delete[] p; } };
good: class Buf { char *p; public: Buf(const Buf &) = delete; Buf &operator=(const Buf &) = delete; ~Buf() { delete[] p; } };

@ too-many-indexes lang=sql profile=quality
sql re (?is)(?:CREATE\s+(?:UNIQUE\s+)?INDEX\s+\w+\s+ON\s+(\w+)\b.*?){1}(?:CREATE\s+(?:UNIQUE\s+)?INDEX\s+\w+\s+ON\s+\1\b.*?){10}
bad: CREATE INDEX i1 ON orders(a);¶CREATE INDEX i2 ON orders(b);¶CREATE INDEX i3 ON orders(c);¶CREATE INDEX i4 ON orders(d);¶CREATE INDEX i5 ON orders(e);¶CREATE INDEX i6 ON orders(f);¶CREATE INDEX i7 ON orders(g);¶CREATE INDEX i8 ON orders(h);¶CREATE INDEX i9 ON orders(i);¶CREATE INDEX i10 ON orders(j);¶CREATE INDEX i11 ON orders(k);
good: CREATE INDEX i1 ON orders(a);¶CREATE INDEX i2 ON orders(b);

@ foreign-member-access lang=r precision=low profile=quality
r rc \bsetMethod\s*\(\s*"\s*"\s*,\s*"\s*"\s*,\s*function\s*\(\s*(\w+)[^)]*\)\s*\1@\w+@
python rc \b(?!self\b)\w+\._(?!_)\w+\b(?=[^\n]*\bdef\b)|\bdef\s+\w+\s*\(\s*self\s*,\s*(\w+)\s*\)\s*:[^\n]*\b\2\._(?!_)\w+
bad: setMethod("total", "Cart", function(x) x@acct@balance)
good: setMethod("total", "Cart", function(x) balance(x@acct))

@ php-include-injection
php rc \b(?:include|include_once|require|require_once)\s*\(?\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b
ini re (?mi)^\s*allow_url_include\s*=\s*On\b
bad: include($_GET["page"] . ".php");
good: include(__DIR__ . "/pages/" . basename($page) . ".php");

@ php-extract-request
php rc \bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\s*\)
php rc \bimport_request_variables\s*\(
ini re (?mi)^\s*register_globals\s*=\s*On\b
bad: extract($_POST);
good: $name = $_POST['name'] ?? '';

@ php-upload-unverified
php rc \b(?:copy|rename|fopen)\s*\(\s*\$_FILES\s*\[[^\]]*\]\s*\[\s*["']\s*["']\s*\] !! is_uploaded_file|move_uploaded_file
php rc \$HTTP_POST_FILES\b
bad: copy($_FILES["f"]["tmp_name"], "up/" . $_FILES["f"]["name"]);
good: move_uploaded_file($_FILES["f"]["tmp_name"], "up/" . bin2hex(random_bytes(8)));

@ exec-regex lang=php
php re \bpreg_replace\s*\(\s*["']([^\w\s\\])(?:(?!\1).)*\1[a-zA-Z]*e[a-zA-Z]*["']
perl re \bs/[^/]*/[^/]*/[a-z]*e[a-z]*
perl re \buse\s+re\s+['"]eval['"]
bad: preg_replace("/(.*)/e", "strtoupper('\1')", $in);
good: preg_replace_callback("/(.*)/", fn($m) => strtoupper($m[1]), $in);

@ null-byte-path lang=php precision=low
php rc \b(?:fopen|file_get_contents|include|readfile)\s*\(\s*\$_(?:GET|POST|REQUEST)\s*\[[^\]]*\]\s*\. !! \\0|\\x00|strpos
bad: fopen($_GET["f"] . ".txt", "r");
good: $f = basename($_GET["f"]); if (strpos($f, "\0") !== false) exit; fopen("data/" . $f . ".txt", "r");

@ dynamic-variable-name lang=php
php rc \$\$\w+|\$\{\s*\$\w+
perl rc \$\{\s*\$\w+\s*\}|&\$\w+\s*\( !! use\s+strict
sink: base::assign:1
sink: base::get:1
bad: $name = $_GET["v"]; echo $$name;
good: $allowed = ["a" => $a]; echo $allowed[$_GET["v"]] ?? "";

@ sql-routine-many-tables lang=sql precision=low profile=quality
sql re (?is)\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:PROCEDURE|FUNCTION|TRIGGER)\b(?:(?!\bEND\b).)*?(?:\b(?:FROM|JOIN|INTO|UPDATE)\s+\w+(?:(?!\bEND\b).)*?){8}
bad: CREATE PROCEDURE p AS SELECT * FROM a JOIN b ON 1=1 JOIN c ON 1=1 JOIN d ON 1=1 JOIN e ON 1=1 JOIN f ON 1=1 JOIN g ON 1=1 JOIN h ON 1=1;
good: CREATE PROCEDURE p AS SELECT * FROM a JOIN b ON 1=1;

@ aspnet-modelstate-unchecked lang=csharp
csharp rc \bpublic\s+(?:async\s+)?(?:Task<)?IActionResult>?\s+\w+\s*\(\s*[A-Z]\w+\s+\w+\s*\)\s*\{(?:(?!ModelState\.IsValid)[^{}])*\}
bad: public IActionResult Save(User u){ db.Add(u); return Ok(); }
good: public IActionResult Save(User u){ if (!ModelState.IsValid) return BadRequest(); db.Add(u); return Ok(); }
