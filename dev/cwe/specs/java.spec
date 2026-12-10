# Java (and C#/Kotlin/Android) rules.
family: java
base: 6400

@ struts-validate-no-super
java rc \bpublic\s+ActionErrors\s+validate\s*\(\s*ActionMapping\s+\w+\s*,\s*HttpServletRequest\s+\w+\s*\)\s*\{(?:(?!super\.validate)[^{}]|\{[^{}]*\})*\}
bad: public ActionErrors validate(ActionMapping m, HttpServletRequest r) { return check(r); }
good: public ActionErrors validate(ActionMapping m, HttpServletRequest r) { ActionErrors e = super.validate(m, r); return e; }

@ struts-form-not-validator
java rc \bclass\s+\w+\s+extends\s+(?:org\.apache\.struts\.action\.)?ActionForm\b
bad: public class LoginForm extends ActionForm {}
good: public class LoginForm extends ValidatorForm {}

@ j2ee-direct-connection
java rc \bDriverManager\.getConnection\s*\(
bad: Connection c = DriverManager.getConnection(url, u, p);
good: Connection c = dataSource.getConnection();

@ j2ee-direct-socket
java rc \bnew\s+(?:Server|Datagram)?Socket\s*\( && \b(?:extends\s+HttpServlet|@WebServlet|@Stateless|@Stateful|@MessageDriven)\b
bad: public class Mail extends HttpServlet { void send() { Socket s = new Socket(host, 25); } }
good: public class Mail extends HttpServlet { @Resource Session mail; }

@ store-mutable-arg
java,csharp rc \bthis\.\w+\s*=\s*\w*(?i:roles|items|list|array|date|keys)\w*\s*;
bad: this.allowedRoles = roles;
good: this.allowedRoles = List.copyOf(roles);

@ expose-mutable-field
java,csharp rc \bpublic\s+(?:byte|char|int|long|String|Object)\s*\[\s*\]\s+get\w*\s*\(\s*\)\s*\{\s*return\s+(?:this\.)?\w+\s*;\s*\}
java rc \bpublic\s+Date\s+get\w*\s*\(\s*\)\s*\{\s*return\s+(?:this\.)?\w+\s*;\s*\}
bad: public byte[] getKey() { return key; }
good: public byte[] getKey() { return key.clone(); }

@ process-exit-in-library lang=java
java rc \b(?:System\.exit|Runtime\.getRuntime\s*\(\s*\)\s*\.\s*(?:exit|halt))\s*\(
r rc (?m)^\s*(?:q|quit)\s*\( && <-\s*function
bad: if (cfg == null) System.exit(1);
good: if (cfg == null) throw new ServletException("missing config");

@ thread-in-servlet
java rc \bnew\s+Thread\s*\([^;]*\)\s*\.\s*start\s*\(|\bExecutors\.new\w+\s*\( && \b(?:extends\s+(?:HttpServlet|Filter)|@WebServlet|@Stateless|@Stateful|@MessageDriven|doPost|doGet)\b
bad: protected void doPost(HttpServletRequest req, HttpServletResponse res) { new Thread(() -> process(req)).start(); }
good: protected void doPost(HttpServletRequest req, HttpServletResponse res) { managedExecutor.submit(() -> process(req)); }

@ session-fixation lang=php
php rc \$_SESSION\s*\[\s*'\s*'\s*\]\s*=\s*\$\w+ && (?i:login|signin|auth) !! session_regenerate_id
php re \$_SESSION\s*\[\s*['"](?:uid|user|user_id)['"]\s*\]\s*= !! session_regenerate_id
java rc \bsession\.setAttribute\s*\(\s*"\s*"\s*,\s*\w*user\w* !! changeSessionId|invalidate\s*\(
javascript,typescript rc \breq\.session\.user\w*\s*= !! regenerate\s*\(
bad: $_SESSION['uid'] = $row['id'];
good: session_regenerate_id(true); $_SESSION['uid'] = $row['id'];

@ catch-npe
java q (catch_clause (catch_formal_parameter (catch_type (type_identifier) @t (#eq? @t "NullPointerException")))) @hit
csharp rc \bcatch\s*\(\s*NullReferenceException\b
bad: try { name = user.getName(); } catch (NullPointerException e) { name = ""; }
good: name = user == null ? "" : user.getName();

@ unsealed-package-security precision=low
java rc (?m)^\s+(?:boolean|void|String)\s+(?i:check\w*|is\w*admin\w*|\w*password\w*|\w*secret\w*)\s*\([^)]*\)\s*\{ !! \b(?:public|private|protected)\s+(?:boolean|void|String)\s+(?i:check|is\w*admin|\w*password|\w*secret)
bad: class Auth {¶    boolean checkAdmin(String u) { return false; }¶}
good: class Auth {¶    private boolean checkAdmin(String u) { return false; }¶}

@ public-clone-not-final
java rc (?s)\bpublic\s+class\s+\w+[^{]*\bimplements\s+[^{]*\bCloneable\b[^{]*\{.*?\bpublic\s+(?!final\b)Object\s+clone\s*\(
bad: public class Acct implements Cloneable { public Object clone() { return null; } }
good: public final class Acct implements Cloneable { public final Object clone() { return null; } }

@ inner-class-sensitive-data precision=low
java rc (?s)\bclass\s+\w+\s*\{[^{}]*\bprivate\s+\w+\s+\w*(?i:password|secret|key|token|credential)\w*\s*;[^{}]*\b(?<!static )class\s+\w+\s*\{
bad: class Login { private String password; class Helper { String p() { return password; } } }
good: class Login { private String password; static class Helper { String p() { return ""; } } }

@ public-mutable-field
java,csharp rc \bpublic\s+(?!static\b|final\b|readonly\b|const\b)\w+(?:<[^>]*>)?\s+\w*(?i:price|limit|max|min|admin|role|password|key|secret|token)\w*\s*[;=]
bad: public String role;
good: private String role;

@ private-collection-returned
java,csharp rc \bpublic\s+\w+(?:\s*\[\s*\]|<[^>]*>)\s+get\w*\s*\(\s*\)\s*\{\s*return\s+(?:this\.)?\w+\s*;\s*\}
bad: public String[] getRoles() { return roles; }
good: public String[] getRoles() { return roles.clone(); }

@ public-array-stored
java,csharp rc \bpublic\s+void\s+set\w*\s*\(\s*\w+\s*\[\s*\]\s+(\w+)\s*\)\s*\{\s*this\.\w+\s*=\s*\1\s*;
bad: public void setRoles(String[] r) { this.roles = r; }
good: public void setRoles(String[] r) { this.roles = r.clone(); }

@ cloneable-sensitive-class
java rc (?s)\bclass\s+\w+[^{]*\bimplements\s+[^{]*\bCloneable\b[^{]*\{(?:(?!CloneNotSupportedException).)*?\b\w*(?i:password|secret|key|token|pin|credential)\w*\s*;
bad: class Creds implements Cloneable { private char[] password; }
good: class Creds { private char[] password; }

@ serializable-sensitive-field
java rc (?s)\bclass\s+\w+[^{]*\bimplements\s+[^{]*\bSerializable\b[^{]*\{(?:(?!NotSerializableException).)*?\b(?:private|protected|public)\s+(?!transient\b)(?:static\s+)?\w+(?:\[\])?\s+\w*(?i:password|secret|key|token|pin|credential)\w*\s*;
csharp rc (?s)\[Serializable\][^{]*\{.*?\b(?:private|public)\s+\w+\s+\w*(?i:password|secret|token)\w*\s*;
bad: class User implements Serializable { private String password; }
good: class User implements Serializable { private transient String password; }

@ public-static-not-final
java rc \bpublic\s+static\s+(?!final\b)(?!class\b|void\b|interface\b|enum\b)\w+(?:<[^>]*>|\[\])?\s+\w+\s*[=;]
csharp rc \bpublic\s+static\s+(?!readonly\b|class\b|void\b)\w+\s+\w+\s*[=;]
bad: public static String ADMIN = "root";
good: public static final String ADMIN = "root";

@ servlet-error-leak
java rc \bcatch\s*\([^)]*\)\s*\{[^{}]*\b(?:response|res|resp)\.getWriter\s*\(\s*\)\s*\.\s*print(?:ln)?\s*\(\s*\w+\.(?:getMessage|toString)\s*\(
java rc \.printStackTrace\s*\(\s*(?:response|res|resp)\.getWriter\s*\(
bad: catch (Exception e) { response.getWriter().println(e.getMessage()); }
good: catch (Exception e) { log.error("request failed", e); response.sendError(500); }

@ java-error-leak
java rc \b\w+\.printStackTrace\s*\(\s*\)
bad: catch (SQLException e) { e.printStackTrace(); }
good: catch (SQLException e) { log.error("query failed", e); }

@ unsynchronized-singleton also=CWE-1096
java rc \bpublic\s+static\s+(?!synchronized\b)\w+\s+get\w*\s*\(\s*\)\s*\{\s*if\s*\(\s*(\w+)\s*==\s*null\s*\)\s*\1\s*=\s*new\b
c,cpp rc \bif\s*\(\s*!\s*(\w+)\s*\)\s*\1\s*=\s*(?:malloc|calloc|new)\b && \bstatic\b !! pthread_once|std::call_once|mutex
bad: static Foo inst; public static Foo get() { if (inst == null) inst = new Foo(); return inst; }
good: static Foo inst; public static synchronized Foo get() { if (inst == null) inst = new Foo(); return inst; }

@ finalize-no-super
java rc \bprotected\s+void\s+finalize\s*\(\s*\)\s*(?:throws\s+\w+\s*)?\{ !! super\.finalize
bad: protected void finalize() { close(); }
good: protected void finalize() throws Throwable { try { close(); } finally { super.finalize(); } }

@ thread-run-not-start
java q (method_invocation object: (object_creation_expression type: (type_identifier) @t (#eq? @t "Thread")) name: (identifier) @n (#eq? @n "run")) @hit
java rc \b(\w+)\s*=\s*new\s+Thread\s*\([^;]*;[\s\S]{0,200}?\b\1\.run\s*\(\s*\)
bad: new Thread(task).run();
good: new Thread(task).start();

@ ejb-synchronization
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?\b(?:synchronized\b|\.wait\s*\(|\.notify(?:All)?\s*\(|java\.util\.concurrent\.locks)
bad: @Stateless public class Svc { public synchronized void run() {} }
good: @Stateless public class Svc { public void run() {} }

@ ejb-awt-swing
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?\b(?:java\.awt|javax\.swing)\.
bad: @Stateless class Svc { void f() { javax.swing.JOptionPane.showMessageDialog(null, "x"); } }
good: @Stateless class Svc { void f() { log.info("x"); } }

@ ejb-java-io
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(
bad: @Stateless class Svc { void f() throws Exception { new FileWriter("/tmp/x"); } }
good: @Stateless class Svc { @Resource DataSource ds; }

@ ejb-sockets
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?\bnew\s+(?:ServerSocket|DatagramSocket|MulticastSocket)\s*\(
bad: @Stateless class Svc { void f() throws Exception { new ServerSocket(8080); } }
good: @Stateless class Svc { void f() { } }

@ ejb-class-loader
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?(?:\.getClassLoader\s*\(|new\s+URLClassLoader\b|\bdefineClass\s*\(|setContextClassLoader\s*\(|extends\s+ClassLoader\b)
bad: @Stateless class Svc { void f() { getClass().getClassLoader().loadClass(n); } }
good: @Stateless class Svc { void f() { } }

@ nonserializable-session-attr precision=low
java rc (?s)\bsession\.setAttribute\s*\([^,]*,\s*new\s+(\w+)\s*\(.*?\bclass\s+\1\s*(?!implements[^{]*Serializable)\{
java rc (?s)\bclass\s+(\w+)\s*\{.*?\bsession\.setAttribute\s*\([^,]*,\s*new\s+\1\s*\(
bad: class Cart {}¶void add(HttpSession session) { session.setAttribute("cart", new Cart()); }
good: class Cart implements Serializable {}¶void add(HttpSession session) { session.setAttribute("cart", new Cart()); }

@ clone-no-super
java rc \bpublic\s+Object\s+clone\s*\(\s*\)\s*\{\s*return\s+new\b
bad: public Object clone() { return new Acct(id); }
good: public Object clone() throws CloneNotSupportedException { return super.clone(); }

@ equals-without-hashcode also=CWE-1097
java rc (?s)\bboolean\s+equals\s*\(\s*Object\b !! \bint\s+hashCode\s*\(
csharp rc (?s)\bbool\s+Equals\s*\(\s*object\b !! GetHashCode
python rc (?m)^\s+def\s+__eq__\s*\( !! __hash__
bad: class P { public boolean equals(Object o) { return true; } }
good: class P { public boolean equals(Object o) { return true; } public int hashCode() { return 1; } }

@ public-static-final-array also=CWE-607
java rc \b(?:public|protected)\s+static\s+final\s+\w+\s*\[\s*\]\s+\w+\s*=\s*\{
java rc \b(?:public|protected)\s+static\s+final\s+(?:List|Map|Set|Date|StringBuilder|ArrayList|HashMap)\b[^;=]*=\s*new\b
bad: public static final String[] ROLES = {"admin", "user"};
good: public static final List<String> ROLES = List.of("admin", "user");

@ public-finalize
java rc \bpublic\s+void\s+finalize\s*\(
bad: public void finalize() { close(); }
good: protected void finalize() throws Throwable { super.finalize(); }

@ empty-synchronized-block
java q (synchronized_statement (block) @b (#match? @b "^\\{\\s*\\}$")) @hit
csharp rc \block\s*\([^)]*\)\s*\{\s*\}
c,cpp rc #pragma\s+omp\s+critical[^\n]*\n\s*\{\s*\}
bad: synchronized (lock) { }
good: synchronized (lock) { count++; }

@ explicit-finalize
java rc \b(?!super\b)\w+\.finalize\s*\(\s*\)
bad: conn.finalize();
good: conn.close();

@ nonserializable-persisted precision=low
java rc (?s)@Stateful\b[^{]*\bclass\s+\w+[^{]*\{[^{}]*\bprivate\s+(?!transient\b)(\w+)\s+\w+\s*;.*?\bclass\s+\1\s*\{
bad: @Stateful class Cart implements Serializable { private Conn c; }¶class Conn {}
good: @Stateful class Cart implements Serializable { private transient Conn c; }¶class Conn {}

@ object-reference-compare
java rc \b\w+\.get\w*\s*\(\s*\)\s*[!=]=\s*\w+\.get\w*\s*\(\s*\)
java rc \b(?:Integer|Long|String|Double|Boolean)\s+(\w+)\b[^;]*;[^;]*\b\1\s*[!=]=\s*(?!null\b)\w
python rc \b\w+\s+is\s+(?:not\s+)?(?!None\b|True\b|False\b)\w+(?:\.\w+)*\s*:
bad: if (a.getId() == b.getId()) save();
good: if (a.getId().equals(b.getId())) save();

@ servlet-uncaught-exception precision=low
java rc \bprotected\s+void\s+do(?:Get|Post)\s*\([^)]*\)\s*throws\s+[\w\s,]+\{(?:(?!\btry\b)[^{}])*\}
bad: protected void doGet(HttpServletRequest q, HttpServletResponse r) throws IOException { r.getWriter().print(db.query(q)); }
good: protected void doGet(HttpServletRequest q, HttpServletResponse r) throws IOException { try { r.getWriter().print(db.query(q)); } catch (Exception e) { r.sendError(500); } }

@ struts-actionform-nonprivate-field
java rc (?s)\bclass\s+\w+\s+extends\s+(?:\w+\.)*(?:ActionForm|ValidatorForm|DynaActionForm)\b[^{]*\{[^{}]*?\b(?:public|protected)\s+(?!\w+\s*\()\w+\s+\w+\s*[;=]
bad: public class LoginForm extends ActionForm { public String password; }
good: public class LoginForm extends ActionForm { private String password; }

@ double-checked-locking
java,csharp rc \bif\s*\(\s*(\w+)\s*==\s*null\s*\)\s*\{\s*(?:synchronized|lock)\s*\([^)]*\)\s*\{\s*if\s*\(\s*\1\s*==\s*null\s*\) !! \bvolatile\s+\w+\s+\w+
cpp rc \bif\s*\(\s*!\s*(\w+)\s*\)\s*\{\s*std::lock_guard[^;]*;\s*if\s*\(\s*!\s*\1\s*\) !! std::atomic
bad: if (inst == null) { synchronized (L.class) { if (inst == null) inst = new L(); } }
good: private static volatile L inst;¶if (inst == null) { synchronized (L.class) { if (inst == null) inst = new L(); } }

@ xquery-injection lang=java
java,csharp rc \.(?:executeQuery|query|execute|compile)\s*\(\s*"\s*"\s*\+\s*\w+\s*\+ && (?i:xquery|basex|saxon|\$\w+\s+in\s+//)
java re \.(?:query|executeQuery)\s*\(\s*"for\s+\$\w+\s+in\b[^"]*"\s*\+
python re \.query\s*\(\s*["']for\s+\$\w+\s+in\b[^"']*["']\s*\+
bad: session.query("for $u in //user[name='" + name + "'] return $u")
good: q = session.query("declare variable $n external; for $u in //user[name=$n] return $u"); q.bind("$n", name)

@ public-accessor-sensitive-field precision=low
java,csharp rc \bpublic\s+void\s+set(?i:role|password|secret|key|token|balance|privilege)\w*\s*\(\s*\w+\s+(\w+)\s*\)\s*\{\s*this\.\w+\s*=\s*\1\s*;\s*\}
bad: public void setRole(String r){ this.role = r; }
good: public void setRole(String r){ authz.requireAdmin(); this.role = r; }

@ expression-language-injection lang=java
java rc \b(?:createValueExpression|parseExpression|ELProcessor\b[^;]*\.eval|Ognl\.getValue)\s*\([^)]*\brequest\.getParameter\s*\(
java rc \.(?:parseExpression|eval)\s*\(\s*(?:request\.getParameter|req\.getParameter)\s*\(
python rc \bjinja2\.Template\s*\(\s*request\.
bad: Expression e = parser.parseExpression(request.getParameter("expr"));
good: Expression e = parser.parseExpression("amount * rate");

@ receiver-action-unchecked
java,kotlin rc \bvoid\s+onReceive\s*\(\s*Context\s+\w+\s*,\s*Intent\s+(\w+)\s*\)\s*\{(?:(?!getAction)[^{}])*\}
bad: public void onReceive(Context c, Intent i) { reset(); }
good: public void onReceive(Context c, Intent i) { if (ACTION_RESET.equals(i.getAction())) reset(); }

@ implicit-intent-sensitive
java,kotlin re \bnew\s+Intent\s*\(\s*"[^"]+"\s*\)\s*;[^;]*\.putExtra\s*\(\s*"(?i:token|password|secret|key)\w*"[^;]*;\s*sendBroadcast\s*\(\s*\w+\s*\)
bad: Intent i = new Intent("com.x.TOKEN"); i.putExtra("token", t); sendBroadcast(i);
good: Intent i = new Intent("com.x.TOKEN"); i.setPackage("com.x.app"); i.putExtra("token", t); sendBroadcast(i, "com.x.permission.TOKEN");

@ static-block-instantiation
java rc \bstatic\s*\{[^{}]*\bnew\s+\w+
bad: static { cache = new HashMap<>(); conn = new Conn(); }
good: private static Conn conn() { return new Conn(); }

@ app-server-lowlevel-resource
java rc (?s)@(?:Stateless|Stateful|Singleton|MessageDriven)\b.*?(?:\bnew\s+Thread\s*\(|\bExecutors\.new\w+\s*\(|\bSystem\.exit\s*\(|\bnew\s+(?:File|FileInputStream|ServerSocket|Socket)\s*\()
bad: @Stateless class Job { void run() { new Thread(r).start(); } }
good: @Stateless class Job { @Resource ManagedExecutorService ex; void run() { ex.submit(r); } }

@ serializable-no-serialization-method precision=low
java rc (?s)\bclass\s+\w+\s+implements\s+[^{]*\bSerializable\b[^{]*\{(?:(?!serialVersionUID|writeObject|readObject).)*?\btransient\b(?:(?!serialVersionUID|writeObject|readObject).)*\}
bad: class S implements Serializable { transient Cache c; }
good: class S implements Serializable { private static final long serialVersionUID = 1L; transient Cache c; private void readObject(ObjectInputStream in) { } }

@ serializable-nonserializable-field
java rc (?s)\bclass\s+\w+\s+implements\s+[^{]*\bSerializable\b[^{]*\{[^{}]*\b(?<!transient\s)(?:Thread|Socket|Connection|InputStream|OutputStream|Lock)\s+\w+\s*;
bad: class S implements Serializable { Thread t; }
good: class S implements Serializable { transient Thread t; }

@ validation-framework-bypassed
java rc @(?:PostMapping|PutMapping|RequestMapping)[^\n]*\n?[^;{]*\(\s*@RequestBody\s+(?!@Valid)\w+
python rc \brequest\.POST\s*\[ !! is_valid\s*\(
bad: @PostMapping void add(@RequestBody User u) { repo.save(u); }
good: @PostMapping void add(@Valid @RequestBody User u) { repo.save(u); }

@ autoboxing-in-loop profile=quality
java rc \b(?:Long|Integer|Double)\s+(\w+)\s*=\s*[^;]+;\s*for\s*\([^)]*\)\s*\{?\s*\1\s*\+=
bad: Long sum = 0L; for (long v : a) sum += v;
good: long sum = 0L; for (long v : a) sum += v;

@ hibernate-hql-injection
java,kotlin rc \b(?:createQuery|createSQLQuery|createNativeQuery)\s*\(\s*"\s*"\s*\+\s*\w+
java,kotlin rc \b(?:createQuery|createSQLQuery|createNativeQuery)\s*\(\s*String\.format\s*\(
bad: session.createQuery("from User where name = '" + name + "'")
good: session.createQuery("from User where name = :n").setParameter("n", name)
