# Python and JavaScript/TypeScript web rules.
family: web
base: 6000

@ join-absolute-path lang=python
python rc \bos\.path\.join\s*\([^)]*,\s*request\.(?:args|form|values|json|files)
javascript,typescript rc \bpath\.(?:join|resolve)\s*\([^)]*,\s*req\.(?:query|body|params)
r rc \bfile\.path\s*\([^)]*,\s*(?:input|req|request)\$[^)]*\) !! basename
bad: open(os.path.join(UPLOADS, request.args["f"]))
good: open(os.path.join(UPLOADS, secure_filename(request.args["f"])))

@ incomplete-element lang=r precision=low
r rc \b(?:jsonlite::)?fromJSON\s*\(\s*\w+\s*\)\s*\$\w+\$
python rc \bjson\.loads\s*\([^)]*\)\s*\[\s*["'][^"']*["']\s*\]\s*\[
javascript,typescript rc \bJSON\.parse\s*\([^)]*\)\.\w+\.\w+
bad: uid <- jsonlite::fromJSON(body)$user$id
good: msg <- jsonlite::fromJSON(body); stopifnot(!is.null(msg$user$id)); uid <- msg$user$id

@ no-password-aging lang=text precision=low file=login.defs
text,ini re (?m)^\s*PASS_MAX_DAYS\s+(?:9{4,}|\d{4,})\b
bad: PASS_MAX_DAYS 99999
good: PASS_MAX_DAYS 90

@ user-management lang=python
python rc \b\w+\.objects\.create(?:_user)?\s*\(\s*\*\*\s*request\.
javascript,typescript rc \b\w+\.create\s*\(\s*req\.body\s*\)
bad: User.objects.create(**request.POST)
good: User.objects.create(username=request.POST["username"])

@ auth-alternate-name lang=python precision=low
python rc \bif\s+\w*path\w*\.startswith\s*\(\s*["']\s*["']\s*\)\s*: !! \.lower\s*\(\)|normpath
javascript,typescript rc \bif\s*\(\s*req\.path\.startsWith\s*\( !! toLowerCase
bad: if path.startswith("/admin"): require_login()
good: if os.path.normpath(path).lower().startswith("/admin"): require_login()

@ replayable-auth lang=javascript
javascript,typescript rc \bignoreExpiration\s*:\s*true
python re ["']verify_exp["']\s*:\s*False
bad: jwt.verify(t, k, { ignoreExpiration: true })
good: jwt.verify(t, k)

@ auth-reflection lang=javascript precision=low
javascript,typescript rc \breturn\s+hmac\s*\(\s*key\s*,\s*req\.(?:body\.)?challenge\s*\)
python rc \breturn\s+hmac\.new\s*\([^,]*,\s*request\.\w+(?:\[[^\]]*\])?
bad: return hmac(key, req.challenge)
good: return hmac(serverKey, serverChallenge)

@ auth-step-skipped lang=python
python re ["']verify_signature["']\s*:\s*False
python rc \bjwt\.decode\s*\([^)]*\bverify\s*=\s*False
python,javascript,typescript re algorithms\s*[=:]\s*\[\s*["']none["']
go rc \bjwt\.UnsafeAllowNoneSignatureType\b
bad: jwt.decode(t, options={"verify_signature": False})
good: jwt.decode(t, key, algorithms=["HS256"], audience="app")

@ no-login-rate-limit lang=javascript precision=low
javascript,typescript re \bapp\.post\s*\(\s*["']/(?:login|signin|token|auth)["'] !! rateLimit|rate-limit|limiter
python re @\w+\.(?:post|route)\s*\(\s*["']/(?:login|signin|token)["'] !! (?i:limiter|ratelimit)
bad: app.post("/login", login)
good: app.post("/login", rateLimit({ windowMs: 60000, max: 5 }), login)

@ single-factor-admin precision=low lang=python
python re @\w+\.route\s*\(\s*["']/admin/login["'] !! (?i:pyotp|otp|totp|webauthn|mfa)
javascript,typescript re \bapp\.post\s*\(\s*["']/admin/login["'] !! (?i:speakeasy|otplib|totp|webauthn|mfa)
bad: @app.route("/admin/login")¶def admin_login(): return check_password()
good: @app.route("/admin/login")¶def admin_login(): return check_password() and pyotp.TOTP(seed).verify(code)

@ password-primary-auth precision=low lang=python
python rc \bdef\s+login\s*\([^)]*\)\s*:[\s\S]*?\b(?:bcrypt\.checkpw|check_password_hash)\s*\( !! (?i:authlib|oidc|openid|webauthn|saml)
bad: def login(u, p):¶    return bcrypt.checkpw(p, stored[u])
good: def login(token):¶    return oidc.verify(token)

@ predictable-prng-output lang=python
python rc \b\w*(?i:token|session|secret|key|nonce)\w*\s*=\s*["']["']\.join\s*\(\s*random\.choice
javascript,typescript rc \b\w*(?i:token|session|secret|key|nonce)\w*\s*=[^;\n]*\bMath\.random\s*\(
java rc \bnew\s+Random\s*\([^)]*\)\s*\.\s*next\w*\s*\([^;]*;\s*//?[^\n]*(?i:token)|\b\w*(?i:token|session)\w*\s*=\s*new\s+Random\b
go rc \b\w*(?i:token|session|secret)\w*\s*:?=[^\n]*\bmath/rand\b|\b\w*(?i:token|session)\w*\s*:?=\s*rand\.(?:Int|Intn|Int63)\s*\(
c,cpp rc \b\w*(?i:token|session|secret)\w*\s*=\s*rand\s*\(\s*\)
bad: token = ''.join(random.choice(ascii_letters) for _ in range(32))
good: token = secrets.token_urlsafe(32)

@ sequential-identifier lang=python precision=low
python,r,javascript,typescript,java,go,c,cpp rc \b\w*(?i:token|session|reset|invite)\w*\s*(?:=|<-)\s*\w*(?i:last|prev|counter)\w*\s*\+\s*1\b
bad: reset_token = last_token + 1
good: reset_token = secrets.token_urlsafe(32)

@ origin-validation lang=javascript also=CWE-940
javascript,typescript re \baddEventListener\s*\(\s*["']message["']\s*,\s*(?:\(?\s*\w+\s*\)?\s*=>|function\s*\(\s*\w+\s*\))(?![^\n]*\.origin)
bad: window.addEventListener("message", e => run(e.data))
good: window.addEventListener("message", e => { if (e.origin === "https://app.example.org") run(e.data); })

@ untrusted-merge-into-trusted lang=javascript
javascript,typescript rc \b(?:Object\.assign|_\.merge|_\.defaultsDeep|merge)\s*\(\s*(?:cfg|config|user|session|settings|options)\w*\s*,\s*req\.(?:body|query)\s*\)
python rc \b(?:config|cfg|user|session|settings)\w*\.update\s*\(\s*request\.(?:json|form|args)
php rc \barray_merge\s*\(\s*\$(?:config|user|settings)\w*\s*,\s*\$_(?:GET|POST|REQUEST)
bad: Object.assign(user, req.body); await user.save();
good: user.name = req.body.name; await user.save();

@ loose-type-comparison lang=php also=CWE-1024
php rc \$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*[!=]=(?!=)
php rc \$\w*(?i:token|hash|password)\w*\s*[!=]=(?!=)
php rc \bin_array\s*\((?![^)]*,\s*true\s*\))[^)]*\$_(?:GET|POST|REQUEST)
javascript,typescript rc \breq\.(?:body|query|params)\.\w+\s*[!=]=(?!=)
bad: if ($_POST['token'] == $stored_hash) login();
good: if (hash_equals($stored_hash, $_POST['token'])) login();

@ csrf-disabled lang=java
java rc \bcsrf\s*\(\s*\)\s*\.\s*disable\s*\(\s*\)|\bcsrf\s*\(\s*\w+\s*->\s*\w+\.disable\s*\(\s*\)\s*\)
python rc @csrf_exempt\b
ruby rc \bskip_before_action\s+:verify_authenticity_token
php rc \$csrf\s*=\s*false|'csrf_protection'\s*=>\s*false
bad: http.csrf().disable();
good: http.csrf(Customizer.withDefaults());

@ plaintext-transport-no-integrity lang=dockerfile
dockerfile,bash re \b(?:wget|curl)\b[^\n]*\b(?:http|ftp|tftp)://(?!localhost|127\.0\.0\.1)
python rc \bftplib\.FTP\s*\(
python re \b(?:urllib\.request\.urlopen|requests\.get)\s*\(\s*["']ftp://
yaml re (?m)\brun:[^\n]*\b(?:wget|curl)\b[^\n]*\bhttp://(?!localhost)
bad: RUN wget http://example.org/tool.tar.gz && tar xzf tool.tar.gz
good: RUN wget https://example.org/tool.tar.gz && echo "abc123  tool.tar.gz" | sha256sum -c && tar xzf tool.tar.gz

@ auto-approve-dangerous-action lang=python
python rc \ballow_dangerous_(?:code|requests)\s*=\s*True
json,yaml re (?i)["']?auto_?approve["']?\s*[:=]\s*(?:true|\[\s*["']\*["']\s*\])
python rc \b(?:PythonREPLTool|ShellTool)\s*\(\s*\) !! HumanApproval
bad: agent = create_pandas_dataframe_agent(llm, df, allow_dangerous_code=True)
good: agent = create_pandas_dataframe_agent(llm, df)

@ security-warning-suppressed lang=python
python q (call function: (attribute) @f (#eq? @f "urllib3.disable_warnings")) @hit
python rc \bwarnings\.(?:filterwarnings|simplefilter)\s*\(\s*["']\s*["'](?:\s*\)|\s*,\s*(?:category\s*=\s*)?\w*Insecure)
r rc \bsuppressWarnings\s*\([^\n]*\b(?:GET|POST|download\.file|curl_fetch_\w+)\s*\(
javascript,typescript rc \bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']0["']
java rc \bsetHostnameVerifier\s*\(\s*\(\s*\w+\s*,\s*\w+\s*\)\s*->\s*true\s*\)
bad: urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
good: requests.get(url, verify=True)

@ unverified-event-source lang=javascript
javascript,typescript re \baddEventListener\s*\(\s*["']message["'][^\n]*\beval\s*\(
javascript,typescript rc \bonmessage\s*=\s*(?:function\s*\(\s*\w+\s*\)|\(?\s*\w+\s*\)?\s*=>)(?![^}\n]*\.origin)
bad: window.addEventListener("message", e => eval(e.data.code))
good: window.addEventListener("message", e => { if (e.origin === trusted) handle(e.data); })

@ error-with-success-status lang=javascript
javascript,typescript rc \bcatch\s*\(\s*\w+\s*\)\s*\{\s*res\.(?:json|send)\s*\(
python rc \breturn\s+jsonify\s*\(\s*error\s*=[^)]*\)\s*,\s*200\b
bad: catch (e) { res.json({ error: e.message }); }
good: catch (e) { res.status(500).json({ error: "internal error" }); }

@ work-before-auth lang=javascript precision=low
javascript,typescript re \bapp\.use\s*\(\s*(?:express\.(?:json|urlencoded)|bodyParser\.\w+)\s*\(\s*\{[^}]*\blimit\s*:\s*["']\d{2,}mb["'][^}]*\}\s*\)\s*\)\s*;?\s*\n?\s*app\.use\s*\(\s*\w*(?i:auth)\w*
bad: app.use(express.json({ limit: "50mb" })); app.use(requireAuth);
good: app.use(requireAuth); app.use(express.json({ limit: "100kb" }));

@ undersized-pool lang=r precision=low
r rc \bpool::dbPool\s*\([^\n]*\bmaxSize\s*=\s*1\b
python rc \bpool_size\s*=\s*1\b
javascript,typescript rc \bnew\s+Pool\s*\(\s*\{[^}]*\bmax\s*:\s*1\b
go rc \bSetMaxOpenConns\s*\(\s*1\s*\)
properties re (?m)maximumPoolSize\s*=\s*1\s*$
bad: pool <- pool::dbPool(RPostgres::Postgres(), maxSize = 1)
good: pool <- pool::dbPool(RPostgres::Postgres(), maxSize = 10)

@ missing-route-authz lang=python precision=low
python re @\w+\.route\s*\(\s*["']/admin/[^"']*["']\s*\)\s*\n\s*def\b !! login_required|permission_required
java re @(?:Request|Get|Post)Mapping\s*\(\s*["']/admin/[^"']*["']\s*\)\s*\n\s*public\b !! @PreAuthorize|@Secured|@RolesAllowed
bad: @app.route("/admin/export")¶def export(): return dump()
good: @app.route("/admin/export")¶@login_required¶def export(): return dump()

@ missing-error-handler lang=javascript
javascript,typescript rc (?m)^\s*\w+\s*\([^;\n]*\)\s*\.then\s*\((?:[^()\n]|\([^()\n]*\))*\)\s*;\s*$
bad: fetchUser(id).then(render);
good: fetchUser(id).then(render).catch(report);

@ regex-html-sanitizer lang=r
r re \bgsub\s*\(\s*["']<script[^"']*["']\s*,\s*["']["']
python re \bre\.sub\s*\(\s*r?["']<script[^"']*["']\s*,\s*["']["']
javascript,typescript re \.replace(?:All)?\s*\(\s*/<script[^/]*/[gimsuy]*\s*,\s*["']["']
php re \bpreg_replace\s*\(\s*["']/<script[^"']*["']\s*,\s*["']["']
java re \.replaceAll\s*\(\s*"<script[^"]*"\s*,\s*""\s*\)
bad: clean <- gsub("<script.*?>.*?</script>", "", x, ignore.case = TRUE)
good: clean <- htmltools::htmlEscape(x)

@ ambiguous-input-abbreviation lang=python
python rc \bArgumentParser\s*\((?![^)]*allow_abbrev\s*=\s*False)[^)]*\) && add_argument\s*\(\s*["']--(\w[\w-]*)["'][\s\S]*add_argument\s*\(\s*["']--\1-
bad: p = argparse.ArgumentParser(); p.add_argument("--no-verify"); p.add_argument("--no-verify-host")
good: p = argparse.ArgumentParser(allow_abbrev=False); p.add_argument("--no-verify"); p.add_argument("--no-verify-host")

@ client-side-auth lang=javascript
javascript,typescript re \bif\s*\(\s*\w*(?i:pw|pass|password|pin|token)\w*(?:\.value)?\s*===?\s*["'][^"']+["']\s*\)
bad: if (pw.value === "s3cret") { showAdmin(); }
good: fetch("/login", { method: "POST", body: new FormData(form) }).then(showAdminIfAllowed);

@ postmessage-wildcard-target lang=javascript
javascript,typescript re \.postMessage\s*\([^)]*,\s*["']\*["']\s*\)
bad: parent.postMessage(token, "*")
good: parent.postMessage(token, "https://app.example.org")

@ prototype-pollution lang=javascript
javascript,typescript rc \bfor\s*\(\s*(?:const|let|var)?\s*(\w+)\s+in\s+\w+\s*\)\s*\{?\s*\w+\s*\[\s*\1\s*\]\s*= !! __proto__|hasOwnProperty|Object\.create\(null\)
javascript,typescript rc \b_\.(?:merge|defaultsDeep|set|zipObjectDeep)\s*\([^)]*req\.(?:body|query)
bad: for (k in src) dst[k] = merge(dst[k], src[k]);
good: for (k of Object.keys(src)) { if (k === "__proto__" || k === "constructor") continue; dst[k] = merge(dst[k], src[k]); }

@ session-timeout-missing lang=xml
xml re <session-timeout>\s*(?:-1|0|[6-9]\d|\d{3,})\s*</session-timeout>
javascript,typescript rc \bsession\s*\(\s*\{(?![^}]*maxAge)[^}]*\}\s*\)
python re \bSESSION_COOKIE_AGE\s*=\s*(?:\d{6,}|8640[1-9]|864[1-9]\d|86[5-9]\d\d|8[7-9]\d{3}|9\d{4})
ini re (?m)^\s*session\.(?:gc_maxlifetime|cookie_lifetime)\s*=\s*(?:0|\d{6,})\s*$
bad: <session-config><session-timeout>-1</session-timeout></session-config>
good: <session-config><session-timeout>30</session-timeout></session-config>

@ logout-no-session-invalidate lang=python
python re @\w+\.route\s*\(\s*["']/(?:logout|signout)["']\s*\)\s*\n\s*def\b !! session\.(?:clear|pop)|logout_user
javascript,typescript re \bapp\.(?:get|post)\s*\(\s*["']/(?:logout|signout)["'] !! session\.destroy|req\.logout
bad: @app.route("/logout")¶def lo(): return redirect("/")
good: @app.route("/logout")¶def lo():¶    session.clear()¶    return redirect("/")

@ credential-change-no-session-revoke lang=python precision=low
python rc \b\w+\.set_password\s*\([^)]*\)\s*;?\s*\n?\s*\w+\.save\s*\(\s*\) !! update_session_auth_hash|session\.(?:regenerate|flush|cycle_key)
bad: user.set_password(p); user.save()
good: user.set_password(p); user.save(); update_session_auth_hash(request, user)

@ credential-expiry-unchecked lang=javascript
javascript,typescript rc \bignoreExpiration\s*:\s*true
go rc \bjwt\.WithoutClaimsValidation\s*\(
bad: jwt.verify(t, k, {ignoreExpiration: true})
good: jwt.verify(t, k)

@ unverified-external-identity lang=javascript
javascript,typescript rc \b\w+\.(?:email|phone)_?[vV]erified\s*=\s*(?:req\.(?:body|query)\.\w+|true)
python rc \b\w+\.(?:email|phone)_verified\s*=\s*(?:request\.\w+|True)
bad: user.email_verified = req.body.email_verified
good: user.email_verified = await verifyEmailToken(req.body.token)

@ long-lived-credential lang=javascript
javascript,typescript re \bexpiresIn\s*:\s*["']?(?:[3-9]\d|\d{3,})d["']?
bash re \bopenssl\s+(?:req|x509)\b[^\n]*-days\s+(?:399|[4-9]\d\d|\d{4,})\b
python re \btimedelta\s*\(\s*days\s*=\s*(?:9[1-9]|\d{3,})\s*\)
bad: jwt.sign(p, k, {expiresIn: "3650d"})
good: jwt.sign(p, k, {expiresIn: "1h"})
