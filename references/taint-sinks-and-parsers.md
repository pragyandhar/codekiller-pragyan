# Domain Playbook: Injection, Taint Flows & Parser Differentials

**Assigned Auditor**: `injection-taint-auditor`  
**Standards Grounding**: OWASP `A01:2025` (SSRF/Path), `A02:2025` (XXE), `A05:2025` (Injection), `A08:2025` (Deser/Proto) · ASVS 5.0 `V1`, `V3`, `V5` · WSTG `INJT-01`–`25` · Distilled from 2,081 Semgrep Rules (266 taint-mode rules)

---

## 1. Universal Untrusted Sources

Treat ALL of the following as **tainted** until validated/canonicalized once and safely parameterized/encoded at the sink:
- HTTP request body, query params, path params, headers (`Host`, `User-Agent`, `Referer`, `X-Forwarded-*`), cookies, uploaded filenames & file bytes
- WebSocket messages, gRPC protobuf fields, GraphQL variables, inbound webhook payloads, message-queue payloads
- Database rows / cache entries previously written by users (second-order SQLi / stored XSS)
- Third-party API responses (`API10:2023`) and **ALL LLM / AI / MCP tool outputs (`LLM05:2026`)**
- Browser DOM sources (`location.search/hash/href`, `document.referrer`, `window.name`, `postMessage` `event.data`, `localStorage`)

---

## 2. Multi-Language Dangerous Sinks Matrix

### SQL, NoSQL & ORM Leaks (`CWE-89`, `V1.2.4`)
| Ecosystem | Dangerous Sinks (Flag when tainted!) | Safe Replacement |
|---|---|---|
| **JS / TS** | `pool.query(\`...${x}\`)`, `knex.raw(\`...\`)`, `sequelize.query(\`...\`)`, `prisma.$queryRawUnsafe` / `$executeRawUnsafe`, Mongoose `find(req.body)`, `$where`, `$function`, `{$regex: input}` | Bound params (`$1`/`?`), Prisma tagged ``$queryRaw`...` ``, primitive-validated schema before Mongo query |
| **Python** | `cursor.execute(f"...")`/`%`/`.format()`, SQLAlchemy `text(f"...")`, Django `.raw(f"...")`, `.extra(where=...)`, `RawSQL(f"...")`, **ORM leak `Model.objects.filter(**request.GET)`** | `cursor.execute("... %s", (val,))`, `text("... :v").bindparams(v=val)`, allowlisted filter keys |
| **Go** | `db.Query("..." + x)`, `fmt.Sprintf` in SQL, GORM `Where("col = " + x)` / `Raw(fmt.Sprintf(...))` / `Order(userInput)` | `db.Query("... ?", x)`, GORM `Where("col = ?", x)`, allowlist map for `ORDER BY` |
| **Java / Kotlin** | `Statement.executeQuery("..." + x)`, `createNativeQuery("..." + x)`, Spring `JdbcTemplate.query("..." + x)`, SpEL injection in `@Query` | `PreparedStatement`, named JPA parameters |
| **C# / .NET** | `SqlCommand("..." + x)`, EF `FromSqlRaw($"...")` | `SqlParameter`, EF `FromSqlInterpolated` |
| **PHP / Ruby** | `mysqli_query("..." . $x)`, Laravel `DB::raw($x)` / `whereRaw($x)`, Doctrine `createQuery("..." . $x)`; Rails `where("col = #{x}")`, `find_by_sql`, **Ransack unrestricted attributes** | PDO prepared statements; ActiveRecord `where(col: x)`, Ransack `ransackable_attributes` allowlist |

- **Non-parameterizable identifiers**: `ORDER BY`, `GROUP BY`, table/column names MUST map through a strict server-side allowlist (`const ALLOWED = { name: 'name', date: 'created_at' }`).
- **ORM Relational Filtering Leaks**: Check Django `__` relation lookups, Prisma nested `where` objects, and Rails Ransack — passing user-controlled filter keys lets attackers probe joined `password_hash`, `reset_token`, or `api_key` fields via boolean/regex oracles!

### OS Command, Code & Template Execution (`CWE-78`, `CWE-94`, `V1.2.5`, `V1.3.2`, `V1.3.7`)
- **JS/TS**: `child_process.exec`/`execSync`, `spawn(..., { shell: true })`, `shelljs.exec`, `eval`, `new Function`, `vm.runIn*`, `vm2` (known sandbox escapes!), dynamic `require(user)`, `ejs.render(user)`, `pug.compile(user)`, `Handlebars.compile(user)`, `nunjucks.renderString(user)`, `_.template(user)`, `setTimeout(string)`.
- **Python**: `os.system`, `os.popen`, `subprocess.*(..., shell=True)`, `asyncio.create_subprocess_shell`, `eval`/`exec`/`compile`, `__import__`/`importlib.import_module(user)`, Jinja2 `Environment().from_string(user)` / Flask `render_template_string(user)`, Airflow formatted `BashOperator`, `user_str.format(**obj)` (attribute leak!).
- **Go / Java / PHP / Ruby / C#**: Go `exec.Command("sh", "-c", user)`, `text/template` for HTML; Java `Runtime.exec(str)`, `ProcessBuilder` with shell, SpEL/OGNL/EL/Freemarker/Velocity SSTI; PHP `exec`/`shell_exec`/`system`/`passthru`/backticks/`eval`/`include($user)`; Ruby `system(str)`/`%x{}`/`Open3` string/`eval`/`send(user)`/`ERB.new(user)`/`render inline:`; C# `Process.Start("cmd", ...)` / Razor template compile.
- **Argument Injection (`CWE-88`)**: Even with `shell=False` / arg arrays, untrusted args starting with `-` (e.g., `--upload-pack=`, `-oProxyCommand=`) inject flags into `git`, `tar`, `ssh`, `curl`, `rsync`, `ffmpeg`. Prefix positional args with `--` and validate against a strict charset allowlist.

### XSS, DOM Clobbering & Client Sinks (`CWE-79`, `V1.2.1`–`V1.2.3`, `V3.2`)
- **Unsafe sinks**: `dangerouslySetInnerHTML`, `innerHTML`/`outerHTML`/`insertAdjacentHTML`, `document.write`, Vue `v-html`, Angular `[innerHTML]` / `bypassSecurityTrust*`, jQuery `.html()`/`$(tainted)`, Django `|safe`/`mark_safe`, Jinja `autoescape=False`, EJS `<%-`, Handlebars `{{{ }}}`, Go `template.HTML(user)`, Rails `raw`/`html_safe`, Monaco `isTrusted: true` hover HTML.
- **URL & Script Contexts**: `href`/`src`/`action`/`window.open`/`location.href` MUST parse via `new URL(x)` and allowlist `protocol` (`https:`, `mailto:` — reject `javascript:`, `data:`, `vbscript:`). Inline JSON in `<script>` MUST escape `<` (to `\u003c`) to prevent `</script>` breakout.
- **Markdown / SVG / DOM Clobbering**: Disable raw HTML in Markdown (`markdown-it({ html: false })`, `rehype-sanitize`), sanitize SVGs or serve with `Content-Disposition: attachment` + CSP `sandbox`, and avoid reading globals like `window.config` without `Object.hasOwn` / safe non-DOM namespaces.

### Deserialization, XXE & Prototype Pollution (`CWE-502`, `CWE-611`, `CWE-1321`, `V1.5`, `V15.3.6`)
- **Deserialization**: Python `pickle`/`cPickle`/`dill`/`shelve`/`marshal`/`jsonpickle`/`yaml.load` (without `SafeLoader`)/`joblib.load`/`torch.load(weights_only=False)`/`numpy.load(allow_pickle=True)`; JS `node-serialize`/`serialize-to-js`/`js-yaml < 4 load`; Java `ObjectInputStream`/`XMLDecoder`/Jackson `enableDefaultTyping`/RMI/Fastjson; C# `BinaryFormatter`/`NetDataContractSerializer`/`TypeNameHandling.All`; PHP `unserialize()`/`phar://`; Ruby `Marshal.load`/`YAML.load`.
- **XXE (`A02:2025`)**: Flag XML parsers without DTDs & external entities disabled (`defusedxml`; Java `disallow-doctype-decl=true`; C# `DtdProcessing.Prohibit` + `XmlResolver = null`; Node `libxmljs` `noent: true`, `node-expat`, `xml2json`). Remember XML hides inside **SAML, SVG, DOCX, XLSX, RSS, SOAP, PDF XFA**!
- **Prototype Pollution (JS/TS)**: Deep merge/clone/path-set (`_.merge`, `_.defaultsDeep`, `_.set(obj, userPath)`, recursive `target[k] = src[k]`, `qs` `allowPrototypes: true`). Reject `__proto__`, `constructor`, `prototype`, or use `Map` / `Object.create(null)`.

### SSRF, Headless Browsers & File / Path Handling (`CWE-918`, `CWE-22`, `CWE-434`, `V5`)
- **SSRF (`A01:2025`, `API7`)**: User-influenced URLs in `fetch`/`axios`/`requests`/`httpx`/`http.Get`, webhook dispatchers, avatar/link previewers, **headless browsers (`puppeteer`/`playwright` `.goto()` / `setContent` / exposed CDP port)**, and **document renderers (`wkhtmltopdf`, WeasyPrint, LibreOffice, LaTeX `--shell-escape`, ImageMagick)**.
  - Must enforce: scheme allowlist (`https:`), host allowlist OR DNS-resolved IP check rejecting private/loopback/link-local/metadata/CGNAT/IPv6-mapped (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254.169.254`, `0.0.0.0`, `::1`, `fc00::/7`, `fe80::/10`, `::ffff:127.0.0.1`), **pin resolved IP to prevent DNS rebinding**, and disable or re-validate HTTP redirects!
- **Path Traversal & Zip Slip (`V5.2`–`V5.3`)**: `path.join(BASE, user)` / `os.path.join(BASE, user)` (note: in Python `os.path.join("/base", "/etc/passwd")` silently drops `/base`!), `res.sendFile`, Flask `send_file`, `tarfile.extractall`/`zipfile.extractall` without verifying `resolved.startswith(base + sep)` + max uncompressed size & entry count (zip bomb). Prefer server-generated UUID filenames + magic-byte content checks (`file-type`, `python-magic`) + `X-Content-Type-Options: nosniff`.
- **CRLF / Header / Email / ReDoS (`V1.2.9`, `V1.3.11`)**: Strip `\r`/`\n` from `Location`, `Set-Cookie`, `Content-Disposition`, SMTP headers, and log lines. Escape user input in `new RegExp(user)` / `re.compile(user)` and audit nested quantifiers `(a+)+` for ReDoS.

---

## 3. Subtle Parser & Protocol Differentials (High-Signal Modern Blind Spots)

1. **JSON Parser Differentials (`WSTG-INJT-11`)**:
   - When a request body crosses >1 parser (WAF/API gateway/middleware validator vs. backend handler, or Go `encoding/json` vs. Node `JSON.parse` vs. Python `json.loads`), check for:
     - **Duplicate keys**: `{"role": "user", "role": "admin"}` (first-wins vs. last-wins)
     - **Numeric precision / scientific notation** (`1e2`, `> 2^53 - 1` precision loss in JS)
     - **Case-insensitive struct binding** (Go `encoding/json` matches `"Role"` / `"rOlE"` case-insensitively!)
   - Fix: Parse ONCE at the boundary with strict schema/duplicate-key rejection and forward the canonical parsed object.
2. **Unicode Normalization & Case-Mapping Bypasses (`WSTG-INJT-17`)**:
   - Check the **order of operations** (`V1.1.1`): if NFKC/NFKD normalization or `.toLowerCase()`/`.toUpperCase()` happens *after* validation/sanitization, fullwidth `＜`/`＇`/`．．／` collapses into `<`/`'`/`../`, Kelvin sign `K` (`U+212A`) maps to `k`, dotless `ı` (`U+0131`) maps to `I`, and `ß` expands to `SS` (breaking length checks and colliding usernames/emails like `admın` → `ADMIN`).
   - Fix: Canonicalize/normalize **once before** validation and uniqueness checks.
3. **HTTP Request Smuggling, Web Cache Deception & Reverse Proxy Misconfigs**:
   - Check `nginx.conf` / Caddy / reverse proxies for: `location /files` without trailing `/` paired with `alias /var/data/` (**Nginx off-by-slash path traversal**), dynamic `proxy_pass $arg_url` (SSRF), `proxy_set_header Upgrade $http_upgrade` enabling **h2c smuggling**, trusting unstripped `X-Forwarded-*` headers, and CDN caching rules matching static extensions on dynamic authenticated paths (`/account/profile.css` → **Web Cache Deception**).
4. **C / C++ / Rust Unsafe Memory (`CWE-119`, `125`, `416`, `787`, `190`)**:
   - Flag `gets`, `strcpy`, `strcat`, `sprintf`, `scanf("%s")`, non-literal `printf(user)`, unchecked `malloc`/`memcpy` lengths & integer overflows in allocation math, use-after-free / double-free, and unjustified `unsafe { ... }` blocks in Rust.

---

## 4. War Room Handoff Triggers (`PF-xxx`)

- SSRF primitive (even blind) → `Handoff-To: infra-supplychain` (check IMDSv1, internal services, Terraform/K8s egress)
- Stored/Reflected XSS or DOM Clobbering → `Handoff-To: auth-access` (check cookie `HttpOnly`, `localStorage` tokens, CORS)
- Prototype pollution or JSON/Unicode parser differential → `Handoff-To: auth-access, logic-concurrency` (check AuthZ bypass / template gadgets)
- Unvalidated LLM/MCP output reaching a sink → `Handoff-To: ai-surface`
