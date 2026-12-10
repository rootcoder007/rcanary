# RC6404: J2EE Bad Practices: Direct Use of Sockets

- **Rule:** `RC6404`
- **Slug:** `j2ee-direct-socket`
- **CWE:** CWE-246
- **Severity:** warning
- **Precision:** high
- **Languages:** java

## What it reports

Java: new Socket( / new ServerSocket( / DatagramSocket( inside a
servlet/EJB class (extends HttpServlet, @WebServlet, @Stateless,
@Stateful, @MessageDriven). Checked here: java.

## Reported

```
public class Mail extends HttpServlet { void send() { Socket s = new Socket(host, 25); } }
```

## Not reported

```
public class Mail extends HttpServlet { @Resource Session mail; }
```

## Suppress it

Put `rcanary: ignore RC6404` in a comment on the line, or on the line above.

