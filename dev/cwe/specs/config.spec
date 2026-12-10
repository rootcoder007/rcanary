# Configuration, deployment and repository rules.
family: config
base: 7000

@ j2ee-no-transport-guarantee lang=xml file=WEB-INF/web.xml
xml re (?i)<transport-guarantee>\s*NONE\s*</transport-guarantee>
xml re (?s)<security-constraint>(?:(?!<user-data-constraint>).)*?</security-constraint>
bad: <web-app><security-constraint><user-data-constraint><transport-guarantee>NONE</transport-guarantee></user-data-constraint></security-constraint></web-app>
good: <web-app><security-constraint><user-data-constraint><transport-guarantee>CONFIDENTIAL</transport-guarantee></user-data-constraint></security-constraint></web-app>

@ j2ee-short-session-id lang=xml file=context.xml
xml re <Manager\b[^>]*\bsessionIdLength\s*=\s*"(?:[0-9]|1[0-5])"
xml re <id-length>\s*(?:[0-9]|[12][0-9]|3[01])\s*</id-length>
bad: <Context><Manager sessionIdLength="8"/></Context>
good: <Context><Manager sessionIdLength="32"/></Context>

@ j2ee-missing-error-page lang=xml file=WEB-INF/web.xml
xml re (?s)<web-app\b(?:(?!<error-page>).)*</web-app>
bad: <web-app><servlet><servlet-name>a</servlet-name></servlet></web-app>
good: <web-app><error-page><exception-type>java.lang.Throwable</exception-type><location>/error</location></error-page></web-app>

@ j2ee-remote-entity-bean lang=xml file=META-INF/ejb-jar.xml
xml re (?s)<entity>(?:(?!</entity>).)*<remote>
java rc \bclass\s+\w+\s+implements\s+[^{]*\bEntityBean\b && @Remote\b
bad: <ejb-jar><entity><ejb-name>Acct</ejb-name><remote>AcctRemote</remote></entity></ejb-jar>
good: <ejb-jar><entity><ejb-name>Acct</ejb-name><local>AcctLocal</local></entity></ejb-jar>

@ j2ee-ejb-permit-all lang=xml file=META-INF/ejb-jar.xml
xml re (?s)<method-permission>(?:(?!</method-permission>).)*(?:<unchecked\s*/>|<role-name>\s*\*\s*</role-name>)
java rc @PermitAll\b && @(?:Stateless|Stateful|Singleton)\b
bad: <ejb-jar><method-permission><unchecked/><method><ejb-name>Admin</ejb-name><method-name>*</method-name></method></method-permission></ejb-jar>
good: <ejb-jar><method-permission><role-name>admin</role-name><method><ejb-name>Admin</ejb-name><method-name>*</method-name></method></method-permission></ejb-jar>

@ ssi-enabled lang=nginx
nginx re (?m)^\s*ssi\s+on\s*;|\{\s*ssi\s+on\s*;
apache re (?mi)^\s*Options\b[^\n]*\+?Includes\b|AddOutputFilter\s+INCLUDES
bad: location / { ssi on; }
good: location / { ssi off; }

@ struts-duplicate-form lang=xml file=WEB-INF/validation.xml
xml re (?s)<form\s+name\s*=\s*"([^"]+)".*<form\s+name\s*=\s*"\1"
bad: <formset><form name="login"></form><form name="login"></form></formset>
good: <formset><form name="login"></form><form name="signup"></form></formset>

@ struts-no-validator-plugin lang=xml file=WEB-INF/struts-config.xml
xml re (?s)<struts-config\b(?:(?!ValidatorPlugIn).)*</struts-config>
bad: <struts-config><action-mappings/></struts-config>
good: <struts-config><plug-in className="org.apache.struts.validator.ValidatorPlugIn"/></struts-config>

@ struts-validator-off lang=xml file=WEB-INF/struts-config.xml
xml re <action\b[^>]*\bvalidate\s*=\s*"false"
java rc \bpublic\s+ActionErrors\s+validate\s*\([^)]*\)\s*\{\s*return\s+null\s*;\s*\}
bad: <struts-config><action-mappings><action path="/pay" name="payForm" validate="false"/></action-mappings></struts-config>
good: <struts-config><action-mappings><action path="/pay" name="payForm" validate="true"/></action-mappings></struts-config>

@ jni-unchecked lang=c
c,cpp rc \bGet(?:StringUTFChars|ByteArrayElements|PrimitiveArrayCritical|IntArrayElements)\s*\([^;]*;\s*(?!if\b)\w+\s*\( !! \bRelease(?:StringUTFChars|ByteArrayElements|PrimitiveArrayCritical|IntArrayElements)\b
bad: const char *s = (*env)->GetStringUTFChars(env, js, NULL); strcpy(buf, s);
good: const char *s = (*env)->GetStringUTFChars(env, js, NULL); if (s == NULL) return; snprintf(buf, sizeof buf, "%s", s); (*env)->ReleaseStringUTFChars(env, js, s);

@ server-banner-disclosure lang=nginx
nginx re (?m)^\s*server_tokens\s+on\s*;
apache re (?mi)^\s*(?:ServerTokens\s+(?:Full|OS)|ServerSignature\s+On)\b
ini re (?mi)^\s*expose_php\s*=\s*On\b
javascript,typescript rc \bexpress\s*\(\s*\) !! x-powered-by|helmet
bad: server_tokens on;
good: server_tokens off;

@ ftp-root-exposure lang=ini file=vsftpd.conf
ini,text,nginx re (?mi)^\s*anonymous_enable\s*=\s*YES\b
ini,text,nginx re (?mi)^\s*anon_upload_enable\s*=\s*YES\b
bad: anonymous_enable=YES
good: anonymous_enable=NO

@ long-password-expiry lang=yaml
yaml,ini,text re (?mi)^\s*pwdMaxAge\s*[:=]\s*(?:0|[4-9]\d{7}|\d{9,})\s*$
yaml,ini,text re (?mi)^\s*(?:PASS_MAX_DAYS|password_expiry_days)\s*[:=\s]\s*(?:36[6-9]|3[7-9]\d|[4-9]\d\d|\d{4,})\b
json re "(?:maxAge|passwordExpiryDays)"\s*:\s*(?:36[6-9]|3[7-9]\d|[4-9]\d\d|\d{4,})\b
bad: pwdMaxAge: 0
good: pwdMaxAge: 7776000

@ over-broad-privilege-grant lang=yaml
yaml re (?m)^\s*permissions\s*:\s*write-all\b
yaml re (?s)kind:\s*ClusterRoleBinding.*?name:\s*cluster-admin
json re "Action"\s*:\s*"\*"[\s\S]{0,200}?"Resource"\s*:\s*"\*"|"Resource"\s*:\s*"\*"[\s\S]{0,200}?"Action"\s*:\s*"\*"
sql re (?i)\bGRANT\s+ALL\b[^;]*\bON\s+\*\.\*|\bGRANT\b[^;]*\bTO\s+PUBLIC\b
bad: permissions: write-all
good: permissions:¶  contents: read

@ unsafe-privilege-definition lang=yaml
yaml re verbs\s*:\s*\[\s*["']\*["']\s*\]|verbs\s*:\s*\[[^\]]*\b(?:escalate|bind|impersonate)\b
json re "Action"\s*:\s*(?:"iam:\*"|"iam:PassRole"|\[[^\]]*"iam:(?:\*|PassRole)")
sql re (?i)\bWITH\s+GRANT\s+OPTION\b|\bCREATE\s+ROLE\b[^;]*\bSUPERUSER\b
bad: rules: [{verbs: ["*"], resources: ["secrets"]}]
good: rules: [{verbs: ["get"], resources: ["configmaps"]}]

@ privilege-chaining lang=yaml precision=low
yaml re (?s)resources\s*:\s*\[[^\]]*\bpods\b[^\]]*\][^\n]*\n?[^\n]*verbs\s*:\s*\[[^\]]*\bcreate\b.*?resources\s*:\s*\[[^\]]*\bsecrets\b[^\]]*\][^\n]*\n?[^\n]*verbs\s*:\s*\[[^\]]*\bget\b
yaml re (?s)verbs\s*:\s*\[[^\]]*\bcreate\b[^\]]*\]\s*,?\s*resources\s*:\s*\[[^\]]*\bpods\b.*?verbs\s*:\s*\[[^\]]*\bget\b[^\]]*\]\s*,?\s*resources\s*:\s*\[[^\]]*\bsecrets\b
bad: rules: [{verbs: [create], resources: [pods]}, {verbs: [get], resources: [secrets]}]
good: rules: [{verbs: [get], resources: [configmaps]}]

@ invariant-in-dynamic-context lang=r precision=low
r,python re \bhost\s*=\s*["'](?:\d{1,3}\.){3}\d{1,3}["']
r,python,javascript,typescript,java re ["'](?:/home/[a-z][\w.-]*/|C:\\\\Users\\\\)[^"']*["']
python re (?m)^\s*DEBUG\s*=\s*True\b
javascript,typescript,json re NODE_ENV["']?\s*[:=]\s*["']development["']
bad: con <- dbConnect(Postgres(), host = "10.0.0.12")
good: con <- dbConnect(Postgres(), host = Sys.getenv("DB_HOST"))

@ udp-amplification-config lang=bash
bash,dockerfile,yaml re \bmemcached\b[^\n]*-U\s*(?!0\b)\d+
text,ini,nginx re (?m)^\s*(?:allow-recursion\s*\{\s*any\s*;|recursion\s+yes\s*;)
ini,text re (?m)^\s*access-control\s*:\s*0\.0\.0\.0/0\s+allow\b
bad: memcached -U 11211 -l 0.0.0.0
good: memcached -U 0 -l 127.0.0.1

@ unprotected-admin-channel lang=bash
bash,dockerfile,yaml re \bjupyter\b[^\n]*--(?:NotebookApp|ServerApp)\.token\s*=\s*(?:''|""|\s)
python re \bc\.(?:NotebookApp|ServerApp)\.token\s*=\s*(?:''|"")
properties,yaml re management\.endpoints\.web\.exposure\.include\s*[:=]\s*["']?\*
text,ini re (?m)^\s*protected-mode\s+no\b
bad: jupyter lab --ip=0.0.0.0 --NotebookApp.token=''
good: jupyter lab --ip=127.0.0.1

@ unprotected-alternate-channel lang=dockerfile
dockerfile,bash,yaml,properties re -agentlib:jdwp=[^"'\s]*address=(?:\*|0\.0\.0\.0):\d+
dockerfile,bash,yaml,json re --inspect(?:-brk)?=0\.0\.0\.0
python re \bdebugpy\.listen\s*\(\s*\(\s*["']0\.0\.0\.0["']
bad: ENTRYPOINT ["java","-agentlib:jdwp=transport=dt_socket,server=y,address=*:5005","-jar","app.jar"]
good: ENTRYPOINT ["java","-jar","app.jar"]

@ wrong-handler-mapping lang=apache
apache re (?mi)^\s*(?:AddType\s+application/x-httpd-php|AddHandler\s+(?:php\d?-script|cgi-script))\b[^\n]*\.(?:jpe?g|png|gif|txt|svg)\b
nginx re (?s)location\s+~\s*\\\.php\$?\s*\{(?:(?!try_files).)*?fastcgi_pass
bad: AddType application/x-httpd-php .jpg
good: AddType image/jpeg .jpg

@ unpinned-dependency lang=yaml
yaml re (?m)\buses:\s*[\w.-]+/[\w./-]+@(?:main|master|latest|HEAD)\s*$
json re "(?:dependencies|devDependencies)"\s*:\s*\{[^}]*"[^"]+"\s*:\s*"(?:\*|latest)"
text raw (?m)^\s*[A-Za-z0-9_.-]+\s*$ && (?m)^\s*[A-Za-z0-9_.-]+\s*(?:==|>=|~=)
dockerfile re (?mi)^\s*FROM\s+[\w./-]+(?::latest)?\s*(?:AS\s+\w+)?\s*$
bad: uses: actions/checkout@main
good: uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11

@ lenient-http-parsing lang=javascript
javascript,typescript rc \binsecureHTTPParser\s*:\s*true
javascript,typescript,json,dockerfile re --insecure-http-parser\b
text,ini re (?m)^\s*option\s+accept-invalid-http-(?:request|response)\b
nginx re (?m)^\s*ignore_invalid_headers\s+off\s*;
bad: http.createServer({ insecureHTTPParser: true }, app)
good: http.createServer(app)

@ trusted-hidden-field lang=html precision=low
html re <input\b[^>]*type\s*=\s*["']hidden["'][^>]*name\s*=\s*["'](?:price|amount|total|role|is_admin|user_id|account|discount)["']
r re \btags\$input\s*\([^)]*type\s*=\s*["']hidden["'][^)]*name\s*=\s*["'](?:price|amount|total|role|is_admin|user_id)["']
python re \brequest\.form\s*\[\s*["'](?:price|amount|total|role|is_admin|discount)["']\s*\]
bad: <form><input type="hidden" name="price" value="19.99"></form>
good: <form><input type="hidden" name="item_id" value="42"></form>

@ dotnet-impersonation lang=xml file=web.config
xml re <identity\b[^>]*\bimpersonate\s*=\s*"true"
csharp rc \bWindowsIdentity\.(?:Impersonate|RunImpersonated)\s*\(
bad: <configuration><system.web><identity impersonate="true" /></system.web></configuration>
good: <configuration><system.web><identity impersonate="false" /></system.web></configuration>

@ vcs-dir-exposed lang=dockerfile
dockerfile re (?mi)^\s*(?:COPY|ADD)\s+\.\s+\S+ !! \bgit\b
repo path (?:^|/)(?:www|public|static|inst/www|docs)/\.(?:git|svn|hg|bzr)(?:/|$)
bad: COPY . /srv/app
good: COPY src/ /srv/app/src/

@ core-dump-exposure lang=dockerfile
dockerfile,bash re \bulimit\s+-c\s+unlimited\b
c,cpp rc \bsetrlimit\s*\(\s*RLIMIT_CORE\b|\bprctl\s*\(\s*PR_SET_DUMPABLE\s*,\s*1\b
repo path (?:^|/)(?:core(?:\.\d+)?|[^/]+\.core|vgcore\.\d+|[^/]+\.m?dmp)$
bad: RUN echo "ulimit -c unlimited" >> /etc/profile
good: RUN echo "ulimit -c 0" >> /etc/profile

@ acl-file-exposed lang=text file=inst/www/.htpasswd
repo path (?:^|/)(?:www|public|static|inst/www)/(?:\.htaccess|\.htpasswd|web\.config|[^/]+\.acl|authorized_keys)$
bad: admin:$apr1$abc$def
good: -

@ backup-file-exposed lang=r file=inst/www/config.R.bak
repo path \.(?:bak|old|orig|swp|swo|sav|tmp)$|~$|(?:^|/)#[^/]*#$
bad: x <- 1
good: -

@ directory-listing-enabled lang=nginx
nginx re (?m)\bautoindex\s+on\s*;
apache re (?mi)^\s*Options\b(?![^\n]*-Indexes)[^\n]*\+?Indexes\b
javascript,typescript rc \bserveIndex\s*\(
python rc \bSimpleHTTPRequestHandler\b|\bhttp\.server\b
r rc \bservr::httd\s*\(
bad: location /files { autoindex on; }
good: location /files { autoindex off; }

@ shell-in-web-root lang=bash file=inst/www/run.sh
repo path (?:^|/)(?:cgi-bin|www|public|static|inst/www)/[^/]+\.(?:sh|pl|cgi|bash)$
php rc \b(?:system|exec|passthru|shell_exec)\s*\(\s*\$_(?:GET|POST|REQUEST)
bad: echo hi
good: -

@ plaintext-config-password lang=properties file=application.properties
properties,yaml,xml re (?mi)^\s*[\w.-]*(?:password|passwd|pwd|secret)[\w.-]*\s*[:=]\s*(?!\$\{|ENC\(|\s*$)[^\s#]{4,}
xml re (?i)\b(?:password|passwd)\s*=\s*"(?!\$\{)[^"]{4,}"
bad: spring.datasource.password=hunter2
good: spring.datasource.password=${DB_PASSWORD}

@ search-index-no-auth lang=yaml
yaml,dockerfile re \bxpack\.security\.enabled\s*[:=]\s*false\b
yaml re \bplugins\.security\.disabled\s*[:=]\s*true\b
bad: environment: ["xpack.security.enabled=false"]
good: environment: ["xpack.security.enabled=true"]

@ secret-in-comment lang=r
* raw (?mi)(?:#|//|/\*|<!--|--)[^\n]*\b(?:password|passwd|token|api_?key|secret)\b\s*[:=]\s*\S{4,}
* raw (?m)(?:#|//|/\*|<!--)[^\n]*(?:BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36})
bad: # db password: hunter2 on 10.0.3.7
good: # the password comes from DB_PASSWORD

@ exposed-wsdl lang=xml file=web.config precision=low
xml re <serviceMetadata\b[^>]*httpGetEnabled\s*=\s*"true"
repo path (?:^|/)(?:www|public|static|inst/www|webapp)/[^/]+\.wsdl$
bad: <behavior><serviceMetadata httpGetEnabled="true"/></behavior>
good: <behavior><serviceMetadata httpGetEnabled="false"/></behavior>

@ docs-advise-disabling-security lang=markdown file=README.md precision=low
text,markdown raw (?i)(?:\bcurl\s+-k\b|\bcurl\s+--insecure|--no-check-certificate|\bssl_verifypeer\s*=\s*0|--trusted-host|\bhttp\.sslVerify\s*=?\s*false|\bchmod\s+777|\bsetenforce\s+0|--no-verify\b)
bad: If install fails, run: options(download.file.method = "wget", download.file.extra = "--no-check-certificate")
good: If install fails, check that your CA certificates are current.

@ external-script-no-sri lang=html
html re <script\b[^>]*\bsrc\s*=\s*["'](?:https?:)?//(?![^"']*\blocalhost)[^"']+["'](?![^>]*\bintegrity\s*=)[^>]*>
html re <link\b[^>]*rel\s*=\s*["']stylesheet["'][^>]*href\s*=\s*["']https?://[^"']+["'](?![^>]*\bintegrity\s*=)[^>]*>
r re \btags\$script\s*\(\s*src\s*=\s*["']https?://[^"']+["'](?![^)]*integrity)
bad: <script src="https://cdn.example.com/lib.js"></script>
good: <script src="https://cdn.example.com/lib.js" integrity="sha384-abc" crossorigin="anonymous"></script>

@ android-exported-component lang=xml file=AndroidManifest.xml
xml re <(?:activity|service|receiver|provider)\b(?=[^>]*android:exported\s*=\s*"true")(?![^>]*android:(?:permission|readPermission|writePermission)\s*=)[^>]*>
bad: <manifest><application><service android:name=".Sync" android:exported="true"/></application></manifest>
good: <manifest><application><service android:name=".Sync" android:exported="false"/></application></manifest>

@ url-scheme-handler-unvalidated lang=java precision=low
java,kotlin rc \bgetIntent\s*\(\s*\)\s*\.getData\s*\(\s*\)\s*;[^;]*;?[^;]*\b\w+\.getQueryParameter\s*\( !! \bif\s*\(|confirm
javascript,typescript rc \bsetAsDefaultProtocolClient\s*\( !! \bnew\s+URL\s*\(
bad: Uri u = getIntent().getData(); transfer(u.getQueryParameter("to"));
good: Uri u = getIntent().getData(); if (isAllowed(u)) confirmThenTransfer(u.getQueryParameter("to"));

@ target-blank-no-noopener lang=html also=CWE-1022
html re <a\b(?=[^>]*\btarget\s*=\s*["']_blank["'])(?![^>]*\brel\s*=\s*["'][^"']*\bnoopener|[^>]*\brel\s*=\s*["'][^"']*\bnoreferrer)[^>]*>
r re \btags\$a\s*\((?=[^)]*\btarget\s*=\s*["']_blank["'])(?![^)]*\brel\s*=)[^)]*\)
javascript,typescript rc \bwindow\.open\s*\(\s*\w+\s*\)
bad: <a href="https://example.org" target="_blank">docs</a>
good: <a href="https://example.org" target="_blank" rel="noopener noreferrer">docs</a>

@ container-isolation lang=dockerfile
dockerfile raw (?ism)\A(?!.*^\s*USER\s+(?!root\b|0\b)\S).*^\s*FROM\b
dockerfile re (?mi)^\s*USER\s+(?:root|0)\s*$
yaml re (?m)^\s*privileged\s*:\s*true\b
yaml re (?m)^\s*(?:network_mode|pid)\s*:\s*["']?host\b
yaml re (?m)^\s*hostPath\s*:\s*\n\s*path\s*:\s*["']?/(?:\s|["']?$)
bad: FROM debian:12¶RUN apt-get update¶CMD ["app"]
good: FROM debian:12¶RUN useradd -r app¶USER app¶CMD ["app"]
