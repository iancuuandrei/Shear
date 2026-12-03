import type { CveExploitClass, VulnInvocationModel, VulnSymbolRule } from '../model/types.js';

/**
 * Extended metadata for bridge/facade and framework-implicit rules without changing
 * the locked `VulnSymbolRule` interface in `packages/core/src/model/types.ts`.
 */
export interface VulnRuleMatchHints {
  /** Facade/bridge import prefixes that route to the vulnerable implementation (e.g. SLF4J -> log4j-core). */
  bridgeModules?: string[];
  /** Frameworks whose request pipeline implicitly invokes the vulnerable component. */
  frameworkTriggers?: string[];
  /** File-level markers that neutralize a vulnerability (e.g. `XStream.setupDefaultSecurity`). */
  safeFilePatterns?: string[];
  /** File-level markers required for a vulnerability to be reachable (e.g. `enableDefaultTyping` for Jackson). */
  requiredFilePatterns?: string[];
}

export const VULN_RULE_MATCH_HINTS: Readonly<Record<string, VulnRuleMatchHints>> = {
  'CVE-2021-44228': { bridgeModules: ['org.slf4j'] },
  'CVE-2021-45046': { bridgeModules: ['org.slf4j'] },
  'CVE-2019-12384': {
    requiredFilePatterns: ['enableDefaultTyping', 'activateDefaultTyping', 'JsonTypeInfo'],
  },
  'CVE-2022-22965': { frameworkTriggers: ['spring'] },
  'CVE-2022-22963': { frameworkTriggers: ['spring'] },
  'CVE-2025-24813': { frameworkTriggers: ['spring', 'tomcat'] },
  'CVE-2021-39144': {
    safeFilePatterns: ['setupDefaultSecurity', 'allowTypesByWildcard', 'allowTypes', 'NoTypePermission'],
  },
  'CVE-2025-29927': { frameworkTriggers: ['nextjs'] },
  'CVE-2025-55182': { frameworkTriggers: ['nextjs'] },
  'CVE-2023-44487': { frameworkTriggers: ['net/http', 'grpc', 'gin', 'echo', 'chi'] },
};

/**
 * 52 primary-source-verified vulnerable-symbol rules across Java/Maven (14),
 * JS/TS/npm (15), Python/PyPI (13), and Go (10), strictly aligned with Resolution W3-R3.
 *
 * Notes on primary-source accuracy:
 * - `CVE-2022-23529` (jsonwebtoken) was officially disputed/retracted and is intentionally excluded;
 *   we model the genuine JWT algorithm-confusion CVEs `CVE-2022-23540` & `CVE-2022-23541` instead.
 * - `CVE-2023-44487`, `CVE-2024-47874`, and `CVE-2023-46136` are explicitly marked `DOS_ONLY` so
 *   Plane-B code reachability is tracked without injecting false Plane-A privilege-escalation edges.
 */
export const VULN_SYMBOL_RULES: readonly VulnSymbolRule[] = [
  // =========================================================================
  // A. Java / Maven (14 rules)
  // =========================================================================
  {
    cveId: 'CVE-2021-44228',
    ecosystem: 'maven',
    packageNames: ['log4j-core', 'org.apache.logging.log4j:log4j-core', 'log4j'],
    importModules: ['org.apache.logging.log4j', 'org.slf4j'],
    vulnerableSymbols: ['Logger.error', 'Logger.warn', 'Logger.info', 'Logger.debug', 'Logger.fatal', 'Logger.log', 'LogManager.getLogger', 'error', 'warn', 'info', 'debug', 'fatal'],
    invocationModel: 'BRIDGE_OR_FACADE',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Remove JndiLookup / sanitize untrusted log arguments & upgrade log4j-core >= 2.17.1',
    codeRefactorPatch: '- LOGGER.info("Request: " + userInput);\n+ LOGGER.info("Request received (sanitized)"); // and set -Dlog4j2.formatMsgNoLookups=true or upgrade log4j-core >= 2.17.1',
    summary: 'Apache Log4j2 JNDI lookup RCE (Log4Shell) reachable via Log4j2 or SLF4J bridge logger calls.',
  },
  {
    cveId: 'CVE-2021-45046',
    ecosystem: 'maven',
    packageNames: ['log4j-core', 'org.apache.logging.log4j:log4j-core'],
    importModules: ['org.apache.logging.log4j', 'org.slf4j'],
    vulnerableSymbols: ['ThreadContext.put', 'MDC.put', 'Logger.error', 'Logger.info', 'Logger.warn'],
    invocationModel: 'BRIDGE_OR_FACADE',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Avoid untrusted ThreadContext/MDC values & upgrade log4j-core >= 2.17.1',
    codeRefactorPatch: '- ThreadContext.put("user", req.getHeader("X-User"));\n+ // Strip JNDI syntax from MDC/ThreadContext or upgrade log4j-core >= 2.17.1',
    summary: 'Apache Log4j2 ThreadContext lookup bypass RCE when non-default PatternLayout uses Context Lookups.',
  },
  {
    cveId: 'CVE-2022-1471',
    ecosystem: 'maven',
    packageNames: ['snakeyaml', 'org.yaml:snakeyaml'],
    importModules: ['org.yaml.snakeyaml'],
    vulnerableSymbols: ['Yaml', 'Constructor', 'Yaml.load', 'Yaml.loadAll', 'Yaml.loadAs', 'load', 'loadAll', 'loadAs'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['SafeConstructor'],
    codeRefactorTitle: 'Instantiate SnakeYAML with SafeConstructor instead of default Constructor',
    codeRefactorPatch: '- Yaml yaml = new Yaml();\n+ Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));',
    summary: 'SnakeYAML unsafe Constructor deserialization RCE when Yaml is instantiated without SafeConstructor.',
  },
  {
    cveId: 'CVE-2017-7525',
    ecosystem: 'maven',
    packageNames: ['jackson-databind', 'com.fasterxml.jackson.core:jackson-databind'],
    importModules: ['com.fasterxml.jackson.databind'],
    vulnerableSymbols: ['ObjectMapper.enableDefaultTyping', 'ObjectMapper.activateDefaultTyping', 'enableDefaultTyping', 'activateDefaultTyping'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['BasicPolymorphicTypeValidator'],
    codeRefactorTitle: 'Disable Jackson polymorphic default typing on ObjectMapper',
    codeRefactorPatch: '- mapper.enableDefaultTyping();\n+ // Remove enableDefaultTyping() or restrict with BasicPolymorphicTypeValidator allowlist',
    summary: 'Jackson-databind polymorphic deserialization RCE via ObjectMapper.enableDefaultTyping().',
  },
  {
    cveId: 'CVE-2019-12384',
    ecosystem: 'maven',
    packageNames: ['jackson-databind', 'com.fasterxml.jackson.core:jackson-databind'],
    importModules: ['com.fasterxml.jackson.databind'],
    vulnerableSymbols: ['ObjectMapper.enableDefaultTyping', 'ObjectMapper.readValue', 'enableDefaultTyping', 'readValue'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['BasicPolymorphicTypeValidator'],
    codeRefactorTitle: 'Remove Jackson default typing before ObjectMapper.readValue()',
    codeRefactorPatch: '- mapper.enableDefaultTyping();\n- mapper.readValue(body, Object.class);\n+ mapper.readValue(body, ExpectedDto.class);',
    summary: 'Jackson-databind Logback/DriverManager gadget RCE when default typing is enabled on ObjectMapper.',
  },
  {
    cveId: 'CVE-2022-42889',
    ecosystem: 'maven',
    packageNames: ['commons-text', 'org.apache.commons:commons-text'],
    importModules: ['org.apache.commons.text'],
    vulnerableSymbols: ['StringSubstitutor.createInterpolator', 'StringLookupFactory.interpolatorStringLookup', 'createInterpolator', 'interpolatorStringLookup'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Replace StringSubstitutor.createInterpolator() with explicit safe StringLookup map',
    codeRefactorPatch: '- StringSubstitutor.createInterpolator().replace(input);\n+ new StringSubstitutor(allowedVarsMap).replace(input);',
    summary: 'Apache Commons Text Text4Shell RCE via default script/dns/url interpolator lookups.',
  },
  {
    cveId: 'CVE-2015-7501',
    ecosystem: 'maven',
    packageNames: ['commons-collections', 'commons-collections:commons-collections'],
    importModules: ['org.apache.commons.collections', 'java.io.ObjectInputStream', 'java.io'],
    vulnerableSymbols: ['ObjectInputStream.readObject', 'InvokerTransformer', 'ChainedTransformer', 'readObject'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['ObjectInputFilter'],
    codeRefactorTitle: 'Replace Java ObjectInputStream.readObject() deserialization with typed JSON',
    codeRefactorPatch: '- Object obj = new ObjectInputStream(in).readObject();\n+ PayloadDto obj = objectMapper.readValue(in, PayloadDto.class);',
    summary: 'Apache Commons Collections InvokerTransformer deserialization gadget RCE via ObjectInputStream.',
  },
  {
    cveId: 'CVE-2022-22965',
    ecosystem: 'maven',
    packageNames: ['spring-beans', 'org.springframework:spring-beans', 'spring-webmvc'],
    importModules: ['org.springframework.web.bind', 'org.springframework.web'],
    vulnerableSymbols: ['WebDataBinder', 'PostMapping', 'RequestMapping', 'ModelAttribute'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['setDisallowedFields'],
    codeRefactorTitle: 'Add WebDataBinder disallowedFields guard for class.* and upgrade Spring Framework',
    codeRefactorPatch: '+ @InitBinder\n+ public void initBinder(WebDataBinder binder) { binder.setDisallowedFields("class.*", "Class.*", "*.class.*", "*.Class.*"); }',
    summary: 'Spring Framework Spring4Shell RCE via ClassLoader property data binding on Spring MVC endpoints.',
  },
  {
    cveId: 'CVE-2022-22963',
    ecosystem: 'maven',
    packageNames: ['spring-cloud-function-context', 'org.springframework.cloud:spring-cloud-function-context'],
    importModules: ['org.springframework.cloud.function'],
    vulnerableSymbols: ['FunctionCatalog', 'RoutingFunction', 'apply'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Disable untrusted spring.cloud.function.routing-expression header evaluation',
    codeRefactorPatch: '+ // Upgrade spring-cloud-function-context >= 3.2.3 and strip spring.cloud.function.routing-expression at ingress',
    summary: 'Spring Cloud Function SpEL injection RCE via spring.cloud.function.routing-expression HTTP header.',
  },
  {
    cveId: 'CVE-2024-38816',
    ecosystem: 'maven',
    packageNames: ['spring-webmvc', 'org.springframework:spring-webmvc'],
    importModules: ['org.springframework.web.servlet.function', 'org.springframework.core.io'],
    vulnerableSymbols: ['RouterFunctions.resources', 'FileSystemResource', 'resources'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Replace RouterFunctions.resources + FileSystemResource with validated static path handler',
    codeRefactorPatch: '- RouterFunctions.resources("/static/**", new FileSystemResource(dir));\n+ // Use ClassPathResource or validate canonicalized path under static root',
    summary: 'Spring WebMvc path traversal via functional web RouterFunctions.resources with FileSystemResource.',
  },
  {
    cveId: 'CVE-2025-24813',
    ecosystem: 'maven',
    packageNames: ['tomcat-embed-core', 'org.apache.tomcat.embed:tomcat-embed-core', 'tomcat-catalina'],
    importModules: ['org.apache.catalina', 'org.springframework.boot'],
    vulnerableSymbols: ['DefaultServlet', 'StandardContext', 'TomcatServletWebServerFactory'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Enforce DefaultServlet readonly=true and disable partial PUT on Tomcat',
    codeRefactorPatch: '+ // Ensure DefaultServlet init-param readonly=true (default) and upgrade tomcat-embed-core >= 9.0.99 / 10.1.35 / 11.0.3',
    summary: 'Apache Tomcat partial PUT path equivalence RCE / info disclosure when write-enabled DefaultServlet is active.',
  },
  {
    cveId: 'CVE-2021-39144',
    ecosystem: 'maven',
    packageNames: ['xstream', 'com.thoughtworks.xstream:xstream'],
    importModules: ['com.thoughtworks.xstream'],
    vulnerableSymbols: ['XStream.fromXML', 'fromXML'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['setupDefaultSecurity', 'allowTypesByWildcard', 'allowTypes'],
    codeRefactorTitle: 'Configure strict XStream type allowlist before calling fromXML()',
    codeRefactorPatch: '+ XStream.setupDefaultSecurity(xstream);\n+ xstream.allowTypes(new Class<?>[]{ AllowedDto.class });',
    summary: 'XStream arbitrary code execution via fromXML() without strict type permission allowlisting.',
  },
  {
    cveId: 'CVE-2021-42392',
    ecosystem: 'maven',
    packageNames: ['h2', 'com.h2database:h2'],
    importModules: ['org.h2', 'java.sql'],
    vulnerableSymbols: ['DriverManager.getConnection', 'JdbcUtils.getConnection', 'WebServlet', 'getConnection'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['^["\']jdbc:h2:mem:', '^["\']jdbc:postgresql:'],
    codeRefactorTitle: 'Validate JDBC URLs against strict allowlist before DriverManager.getConnection()',
    codeRefactorPatch: '- DriverManager.getConnection(userJdbcUrl);\n+ if (!ALLOWED_JDBC_URLS.contains(userJdbcUrl)) throw new SecurityException("Blocked JDBC URL");',
    summary: 'H2 Database JNDI remote class loading RCE via untrusted JDBC connection URLs or H2 Web Console.',
  },
  {
    cveId: 'CVE-2022-21724',
    ecosystem: 'maven',
    packageNames: ['postgresql', 'org.postgresql:postgresql'],
    importModules: ['org.postgresql', 'java.sql'],
    vulnerableSymbols: ['DriverManager.getConnection', 'PGProperty.SOCKET_FACTORY', 'getConnection'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['^["\']jdbc:postgresql://[a-zA-Z0-9._-]+(?::\\d+)?/[a-zA-Z0-9_-]+["\']'],
    codeRefactorTitle: 'Reject untrusted PostgreSQL JDBC query parameters (socketFactory/loggerFile)',
    codeRefactorPatch: '- DriverManager.getConnection(reqJdbcUrl);\n+ // Build JDBC URL from static host/db config; reject socketFactory/sslfactory/loggerFile query params',
    summary: 'PostgreSQL JDBC driver RCE via attacker-controlled socketFactory/sslfactory/loggerFile URL properties.',
  },

  // =========================================================================
  // B. JavaScript / TypeScript / npm (15 rules — includes CVE-2023-45857 & CVE-2025-27152 per W3-R3)
  // =========================================================================
  {
    cveId: 'CVE-2020-8203',
    ecosystem: 'npm',
    packageNames: ['lodash', 'lodash.zipobjectdeep'],
    importModules: ['lodash', 'lodash/zipObjectDeep', 'lodash.zipobjectdeep'],
    vulnerableSymbols: ['zipObjectDeep', '_.zipObjectDeep'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Replace _.zipObjectDeep() with prototype-safe Map/Object.create(null) builder',
    codeRefactorPatch: '- const cfg = _.zipObjectDeep(keys, values);\n+ const cfg = Object.create(null); // reject __proto__, constructor, prototype segments',
    summary: 'Lodash prototype pollution via zipObjectDeep() leading to RCE/auth bypass in Node.js services.',
  },
  {
    cveId: 'CVE-2021-23337',
    ecosystem: 'npm',
    packageNames: ['lodash', 'lodash.template'],
    importModules: ['lodash', 'lodash/template', 'lodash.template'],
    vulnerableSymbols: ['template', '_.template'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Remove untrusted options/variable passed to _.template()',
    codeRefactorPatch: '- _.template(tpl, req.body.options);\n+ // Replace _.template() with static template strings or safe escaping renderer',
    summary: 'Lodash command injection via _.template() variable option.',
  },
  {
    cveId: 'CVE-2019-10744',
    ecosystem: 'npm',
    packageNames: ['lodash', 'lodash.defaultsdeep', 'lodash.merge', 'lodash.mergewith'],
    importModules: ['lodash', 'lodash/defaultsDeep', 'lodash/merge', 'lodash/mergeWith', 'lodash.defaultsdeep', 'lodash.merge'],
    vulnerableSymbols: ['defaultsDeep', 'merge', 'mergeWith', '_.defaultsDeep', '_.merge', '_.mergeWith'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Sanitize __proto__/constructor keys before lodash.defaultsDeep()/merge()',
    codeRefactorPatch: '- _.defaultsDeep(target, req.body);\n+ safeAssign(target, stripProtoKeys(req.body));',
    summary: 'Lodash prototype pollution via defaultsDeep()/merge() on untrusted JSON objects.',
  },
  {
    cveId: 'CVE-2022-23540',
    ecosystem: 'npm',
    packageNames: ['jsonwebtoken'],
    importModules: ['jsonwebtoken'],
    vulnerableSymbols: ['verify', 'jwt.verify'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['algorithms\\s*:'],
    codeRefactorTitle: 'Pin explicit algorithms allowlist in jwt.verify() options',
    codeRefactorPatch: '- jwt.verify(token, publicKey);\n+ jwt.verify(token, publicKey, { algorithms: ["RS256"] });',
    summary: 'jsonwebtoken signature verification bypass (`alg: none`) when `algorithms` option is omitted.',
  },
  {
    cveId: 'CVE-2022-23541',
    ecosystem: 'npm',
    packageNames: ['jsonwebtoken'],
    importModules: ['jsonwebtoken'],
    vulnerableSymbols: ['verify', 'jwt.verify'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['algorithms\\s*:'],
    codeRefactorTitle: 'Restrict jwt.verify() to explicit asymmetric algorithms (block HS256 key confusion)',
    codeRefactorPatch: '- jwt.verify(token, key);\n+ jwt.verify(token, key, { algorithms: ["RS256"] });',
    summary: 'jsonwebtoken asymmetric/HMAC key confusion bypass when explicit `algorithms` option is missing.',
  },
  {
    cveId: 'CVE-2023-37466',
    ecosystem: 'npm',
    packageNames: ['vm2'],
    importModules: ['vm2'],
    vulnerableSymbols: ['VM', 'NodeVM', 'VMScript', 'VM.run', 'NodeVM.run', 'run'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Migrate off deprecated vm2 sandbox (unpatchable sandbox escape)',
    codeRefactorPatch: '- const vm = new VM(); vm.run(userScript);\n+ // Replace vm2 with isolated-vm or separate OS/container sandbox',
    summary: 'vm2 sandbox escape RCE allowing arbitrary host code execution via VM/NodeVM.run().',
  },
  {
    cveId: 'CVE-2024-29041',
    ecosystem: 'npm',
    packageNames: ['express'],
    importModules: ['express'],
    vulnerableSymbols: ['res.redirect', 'res.location', 'redirect', 'location'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['^["\']/[a-zA-Z0-9/_-]*["\']$'],
    codeRefactorTitle: 'Validate redirect targets against same-origin allowlist before res.redirect()',
    codeRefactorPatch: '- res.redirect(req.query.next);\n+ res.redirect(validateSafeRelativePath(req.query.next));',
    summary: 'Express open redirect bypass via malformed URLs passed to res.redirect() / res.location().',
  },
  {
    cveId: 'CVE-2025-27152',
    ecosystem: 'npm',
    packageNames: ['axios'],
    importModules: ['axios'],
    vulnerableSymbols: ['axios', 'axios.get', 'axios.post', 'axios.put', 'axios.delete', 'axios.request', 'axios.create', 'get', 'post', 'request'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'SSRF_IMDS',
    safeArgPatterns: ['allowAbsoluteUrls\\s*:\\s*false', '^["\']https?://[a-zA-Z0-9._-]+(?::\\d+)?/[a-zA-Z0-9/_.-]*["\']'],
    codeRefactorTitle: 'Disable allowAbsoluteUrls and validate target hosts in axios requests',
    codeRefactorPatch: '- axios.get(userPath, { baseURL: INTERNAL_API });\n+ axios.get(userPath, { baseURL: INTERNAL_API, allowAbsoluteUrls: false });',
    summary: 'Axios SSRF / credential leakage when absolute URLs override configured baseURL.',
  },
  {
    cveId: 'CVE-2023-45857',
    ecosystem: 'npm',
    packageNames: ['axios'],
    importModules: ['axios'],
    vulnerableSymbols: ['axios', 'axios.get', 'axios.post', 'axios.put', 'axios.delete', 'axios.request', 'axios.create', 'get', 'post', 'request'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['withCredentials\\s*:\\s*false', 'xsrfCookieName\\s*:\\s*(?:undefined|null|false)'],
    codeRefactorTitle: 'Disable cross-host XSRF-TOKEN forwarding in axios client configuration',
    codeRefactorPatch: '- axios.get(targetUrl, { withCredentials: true });\n+ axios.get(targetUrl, { withCredentials: false, xsrfCookieName: undefined });',
    summary: 'Axios XSRF-TOKEN cookie confidentiality leak to third-party hosts on outbound requests.',
  },
  {
    cveId: 'CVE-2021-37701',
    ecosystem: 'npm',
    packageNames: ['tar', 'node-tar'],
    importModules: ['tar'],
    vulnerableSymbols: ['tar.extract', 'tar.x', 'tar.Unpack', 'extract', 'x', 'Unpack'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Validate archive entries and disable symlink extraction in node-tar',
    codeRefactorPatch: '- await tar.extract({ file: archivePath, cwd: dest });\n+ await tar.extract({ file: archivePath, cwd: dest, preservePaths: false, filter: (_, entry) => entry.type !== "SymbolicLink" });',
    summary: 'node-tar arbitrary file overwrite via symlink/directory traversal during tar.extract() / tar.x().',
  },
  {
    cveId: 'CVE-2022-29078',
    ecosystem: 'npm',
    packageNames: ['ejs'],
    importModules: ['ejs'],
    vulnerableSymbols: ['ejs.render', 'ejs.renderFile', 'ejs.compile', 'render', 'renderFile', 'compile', 'res.render'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Never pass raw req.query/req.body as EJS template options (blocks outputFunctionName RCE)',
    codeRefactorPatch: '- res.render("page", req.query);\n+ res.render("page", { title: String(req.query.title ?? "") });',
    summary: 'EJS server-side template injection RCE via untrusted settings["view options"].outputFunctionName.',
  },
  {
    cveId: 'CVE-2021-23369',
    ecosystem: 'npm',
    packageNames: ['handlebars'],
    importModules: ['handlebars'],
    vulnerableSymbols: ['Handlebars.compile', 'compile'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['strict\\s*:\\s*false'],
    codeRefactorTitle: 'Avoid compiling untrusted Handlebars templates with strict mode',
    codeRefactorPatch: '- Handlebars.compile(userTemplate, { strict: true })(data);\n+ // Precompile trusted templates at build time and upgrade handlebars >= 4.7.7',
    summary: 'Handlebars RCE via untrusted template compilation when strict mode or prototype access is enabled.',
  },
  {
    cveId: 'CVE-2020-7660',
    ecosystem: 'npm',
    packageNames: ['serialize-javascript'],
    importModules: ['serialize-javascript'],
    vulnerableSymbols: ['serialize'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['unsafe\\s*:\\s*false', 'isJSON\\s*:\\s*true'],
    codeRefactorTitle: 'Use JSON.stringify or serialize-javascript { isJSON: true } instead of unsafe JS serialization',
    codeRefactorPatch: '- serialize(userPayload);\n+ serialize(userPayload, { isJSON: true });',
    summary: 'serialize-javascript RCE via deleteFunctions/RegExp injection when serializing untrusted objects.',
  },
  {
    cveId: 'CVE-2025-29927',
    ecosystem: 'npm',
    packageNames: ['next'],
    importModules: ['next/server', 'next'],
    vulnerableSymbols: ['NextResponse.next', 'middleware'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Strip x-middleware-subrequest header at Ingress/Envoy and upgrade Next.js',
    codeRefactorPatch: '+ // Strip x-middleware-subrequest at ingress/mesh and upgrade next >= 14.2.25 / 15.2.3',
    summary: 'Next.js middleware authorization bypass via forged x-middleware-subrequest HTTP header.',
  },
  {
    cveId: 'CVE-2025-55182',
    ecosystem: 'npm',
    packageNames: ['react-server-dom-webpack', 'react-server-dom-turbopack', 'next'],
    importModules: ['react-server-dom-webpack', 'next/server', 'next'],
    vulnerableSymbols: ['decodeReply', 'decodeAction', 'middleware', 'POST'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Upgrade react-server-dom-webpack / Next.js to patched RSC Flight decoder',
    codeRefactorPatch: '+ // Upgrade react-server-dom-webpack >= 19.0.1 / 19.1.2 / 19.2.1 and Next.js patched release',
    summary: 'React Server Components (React2Shell) unauthenticated Flight protocol deserialization RCE.',
  },

  // =========================================================================
  // C. Python / PyPI (13 rules — includes CVE-2024-22195 & CVE-2022-2309 per W3-R3)
  // =========================================================================
  {
    cveId: 'CVE-2020-14343',
    ecosystem: 'pypi',
    packageNames: ['pyyaml', 'yaml'],
    importModules: ['yaml'],
    vulnerableSymbols: ['yaml.load', 'yaml.full_load', 'yaml.load_all', 'yaml.FullLoader', 'yaml.UnsafeLoader', 'load', 'full_load', 'load_all'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['SafeLoader', 'CSafeLoader', 'BaseLoader'],
    codeRefactorTitle: 'Replace yaml.load() / FullLoader with yaml.safe_load()',
    codeRefactorPatch: '- data = yaml.load(body, Loader=yaml.FullLoader)\n+ data = yaml.safe_load(body)',
    summary: 'PyYAML arbitrary code execution via FullLoader / UnsafeLoader in yaml.load().',
  },
  {
    cveId: 'CVE-2024-34064',
    ecosystem: 'pypi',
    packageNames: ['jinja2'],
    importModules: ['jinja2', 'flask'],
    vulnerableSymbols: ['Template', 'Environment.from_string', 'from_string', 'render_template_string', 'xmlattr'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['autoescape\\s*=\\s*(?:True|select_autoescape)'],
    codeRefactorTitle: 'Replace dynamic Jinja2 Template/render_template_string with static sandboxed template file',
    codeRefactorPatch: '- return render_template_string(user_tpl)\n+ return render_template("safe_view.html", data=user_data)',
    summary: 'Jinja2 attribute/SSTI injection via untrusted template strings or xmlattr filter keys.',
  },
  {
    cveId: 'CVE-2024-22195',
    ecosystem: 'pypi',
    packageNames: ['jinja2'],
    importModules: ['jinja2', 'flask'],
    vulnerableSymbols: ['Template', 'Environment.from_string', 'from_string', 'render_template_string', 'xmlattr', 'Environment'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['autoescape\\s*=\\s*(?:True|select_autoescape)'],
    codeRefactorTitle: 'Sanitize xmlattr filter keys & avoid rendering untrusted Jinja2 templates',
    codeRefactorPatch: '- env = Environment()\n+ env = Environment(autoescape=True) # and upgrade jinja2 >= 3.1.3',
    summary: 'Jinja2 xmlattr filter HTML attribute injection when keys contain whitespace or untrusted input.',
  },
  {
    cveId: 'CVE-2023-45803',
    ecosystem: 'pypi',
    packageNames: ['urllib3'],
    importModules: ['urllib3'],
    vulnerableSymbols: ['PoolManager.request', 'PoolManager.urlopen', 'HTTPConnectionPool.urlopen', 'request', 'urlopen'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['redirect\\s*=\\s*False'],
    codeRefactorTitle: 'Disable automatic cross-origin redirects (`redirect=False`) in urllib3 requests',
    codeRefactorPatch: '- http.request("POST", url, body=payload)\n+ http.request("POST", url, body=payload, redirect=False)',
    summary: 'urllib3 retains sensitive request body/headers across HTTP 301/302/303 redirects.',
  },
  {
    cveId: 'CVE-2024-26130',
    ecosystem: 'pypi',
    packageNames: ['cryptography'],
    importModules: ['cryptography.hazmat.primitives.serialization.pkcs12', 'cryptography'],
    vulnerableSymbols: ['pkcs12.serialize_key_and_certificates', 'serialize_key_and_certificates'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Validate matching key/certificate pairs before pkcs12.serialize_key_and_certificates()',
    codeRefactorPatch: '+ # Verify cert.public_key() matches private_key.public_key() and upgrade cryptography >= 42.0.4',
    summary: 'Python cryptography NULL pointer dereference in pkcs12.serialize_key_and_certificates().',
  },
  {
    cveId: 'CVE-2024-34069',
    ecosystem: 'pypi',
    packageNames: ['werkzeug', 'flask'],
    importModules: ['werkzeug.debug', 'werkzeug.serving', 'werkzeug', 'flask'],
    vulnerableSymbols: ['DebuggedApplication', 'run_simple', 'app.run'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['debug\\s*=\\s*False', 'use_debugger\\s*=\\s*False'],
    codeRefactorTitle: 'Disable Werkzeug interactive debugger in production (use gunicorn/uvicorn)',
    codeRefactorPatch: '- app.run(host="0.0.0.0", debug=True)\n+ # Serve via gunicorn without Werkzeug DebuggedApplication',
    summary: 'Werkzeug debugger RCE allowing remote code execution via interactive console domain check bypass.',
  },
  {
    cveId: 'CVE-2022-29217',
    ecosystem: 'pypi',
    packageNames: ['pyjwt', 'jwt'],
    importModules: ['jwt'],
    vulnerableSymbols: ['jwt.decode', 'decode'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['algorithms\\s*='],
    codeRefactorTitle: 'Explicitly pin algorithms=[...] in PyJWT jwt.decode()',
    codeRefactorPatch: '- payload = jwt.decode(token, key)\n+ payload = jwt.decode(token, key, algorithms=["RS256"])',
    summary: 'PyJWT key confusion auth bypass when jwt.decode() omits explicit algorithms allowlist.',
  },
  {
    cveId: 'CVE-2023-32681',
    ecosystem: 'pypi',
    packageNames: ['requests'],
    importModules: ['requests'],
    vulnerableSymbols: ['requests.get', 'requests.post', 'requests.put', 'requests.delete', 'requests.request', 'Session.send'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'SSRF_IMDS',
    safeArgPatterns: ['allow_redirects\\s*=\\s*False'],
    codeRefactorTitle: 'Disable untrusted outbound redirects (`allow_redirects=False`) in Python requests',
    codeRefactorPatch: '- requests.get(url)\n+ requests.get(url, allow_redirects=False)',
    summary: 'Python requests leaks Proxy-Authorization headers to redirected destination servers.',
  },
  {
    cveId: 'CVE-2023-50447',
    ecosystem: 'pypi',
    packageNames: ['pillow', 'pil'],
    importModules: ['PIL.ImageMath', 'PIL'],
    vulnerableSymbols: ['ImageMath.eval', 'PIL.ImageMath.eval', 'eval'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Remove untrusted expressions passed to PIL.ImageMath.eval()',
    codeRefactorPatch: '- ImageMath.eval(expr, a=img)\n+ # Replace ImageMath.eval with ImageChops / Pillow >= 10.2.0',
    summary: 'Pillow arbitrary code execution via ImageMath.eval() environment parameter.',
  },
  {
    cveId: 'CVE-2021-43818',
    ecosystem: 'pypi',
    packageNames: ['lxml'],
    importModules: ['lxml.html.clean', 'lxml.html', 'lxml'],
    vulnerableSymbols: ['Cleaner', 'clean_html', 'lxml.html.clean.Cleaner'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Replace lxml.html.clean with nh3/bleach strict HTML sanitizer',
    codeRefactorPatch: '- safe_html = clean_html(raw_html)\n+ safe_html = nh3.clean(raw_html)',
    summary: 'lxml HTML Cleaner script injection bypass via crafted SVG/data URIs.',
  },
  {
    cveId: 'CVE-2022-2309',
    ecosystem: 'pypi',
    packageNames: ['lxml'],
    importModules: ['lxml.etree', 'lxml.html', 'lxml'],
    vulnerableSymbols: ['fromstring', 'parse', 'XML', 'HTML', 'iterparse', 'iterwalk', 'XMLParser'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    safeArgPatterns: ['resolve_entities\\s*=\\s*False'],
    codeRefactorTitle: 'Replace untrusted lxml XML parsing with defusedxml or upgrade lxml >= 4.9.1',
    codeRefactorPatch: '- root = etree.fromstring(xml_bytes)\n+ root = defusedxml.ElementTree.fromstring(xml_bytes)',
    summary: 'lxml iterwalk/etree NULL pointer dereference and untrusted XML parsing flaw in lxml < 4.9.1.',
  },
  {
    cveId: 'CVE-2024-47874',
    ecosystem: 'pypi',
    packageNames: ['starlette', 'fastapi'],
    importModules: ['starlette', 'fastapi'],
    vulnerableSymbols: ['Request.form', 'UploadFile', 'Form', 'form'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'DOS_ONLY',
    codeRefactorTitle: 'Upgrade starlette >= 0.40.0 to enforce multipart part-size limits',
    codeRefactorPatch: '+ # Upgrade starlette >= 0.40.0 (enforces max_part_size on multipart forms)',
    summary: 'Starlette/FastAPI unbounded multipart form memory exhaustion DoS (Plane-B reachable, Plane-A DOS_ONLY).',
  },
  {
    cveId: 'CVE-2023-46136',
    ecosystem: 'pypi',
    packageNames: ['werkzeug', 'flask'],
    importModules: ['werkzeug.http', 'werkzeug', 'flask'],
    vulnerableSymbols: ['parse_options_header', 'request.files'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'DOS_ONLY',
    codeRefactorTitle: 'Upgrade werkzeug >= 3.0.1 to harden multipart CR/LF boundary parser',
    codeRefactorPatch: '+ # Upgrade werkzeug >= 3.0.1',
    summary: 'Werkzeug multipart boundary high-CPU DoS (Plane-B reachable, Plane-A DOS_ONLY).',
  },

  // =========================================================================
  // D. Go (10 rules — includes CVE-2023-29401 & CVE-2024-24790 per W3-R3)
  // =========================================================================
  {
    cveId: 'CVE-2024-45337',
    ecosystem: 'golang',
    packageNames: ['golang.org/x/crypto', 'golang.org/x/crypto/ssh'],
    importModules: ['golang.org/x/crypto/ssh'],
    vulnerableSymbols: ['ServerConfig.PublicKeyCallback', 'PublicKeyCallback', 'NewServerConn'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Verify final authenticated key in Permissions.Extensions and upgrade golang.org/x/crypto >= v0.31.0',
    codeRefactorPatch: '+ // Upgrade golang.org/x/crypto >= v0.31.0 and inspect conn.Permissions.Extensions["pubkey-fp"]',
    summary: 'golang.org/x/crypto/ssh server authentication bypass via PublicKeyCallback misuse.',
  },
  {
    cveId: 'CVE-2023-48795',
    ecosystem: 'golang',
    packageNames: ['golang.org/x/crypto', 'golang.org/x/crypto/ssh'],
    importModules: ['golang.org/x/crypto/ssh'],
    vulnerableSymbols: ['Dial', 'NewServerConn', 'NewClientConn', 'ssh.Dial', 'ssh.NewServerConn', 'ssh.NewClientConn'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Upgrade golang.org/x/crypto >= v0.17.0 for strict-kex Terrapin mitigation',
    codeRefactorPatch: '+ // Upgrade golang.org/x/crypto >= v0.17.0 (enables kex-strict-c-v00@openssh.com)',
    summary: 'SSH Terrapin prefix truncation MitM vulnerability in golang.org/x/crypto/ssh.',
  },
  {
    cveId: 'CVE-2023-44487',
    ecosystem: 'golang',
    packageNames: ['golang.org/x/net', 'golang.org/x/net/http2', 'google.golang.org/grpc'],
    importModules: ['golang.org/x/net/http2', 'net/http', 'google.golang.org/grpc'],
    vulnerableSymbols: ['ConfigureServer', 'ListenAndServeTLS', 'NewServer'],
    invocationModel: 'FRAMEWORK_IMPLICIT',
    exploitClass: 'DOS_ONLY',
    codeRefactorTitle: 'Upgrade golang.org/x/net >= v0.17.0 and google.golang.org/grpc >= v1.58.3',
    codeRefactorPatch: '+ // Upgrade golang.org/x/net >= v0.17.0 (HTTP/2 Rapid Reset stream-reset cap)',
    summary: 'HTTP/2 Rapid Reset DoS in Go net/http2 & gRPC (Plane-B reachable, Plane-A DOS_ONLY).',
  },
  {
    cveId: 'CVE-2024-45338',
    ecosystem: 'golang',
    packageNames: ['golang.org/x/net', 'golang.org/x/net/html'],
    importModules: ['golang.org/x/net/html'],
    vulnerableSymbols: ['Parse', 'ParseFragment', 'ParseWithOptions', 'html.Parse', 'html.ParseFragment'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Upgrade golang.org/x/net >= v0.33.0 or cap HTML input size before html.Parse()',
    codeRefactorPatch: '- doc, err := html.Parse(r.Body)\n+ doc, err := html.Parse(io.LimitReader(r.Body, 256*1024)) // and upgrade golang.org/x/net >= v0.33.0',
    summary: 'golang.org/x/net/html non-linear parsing flaw reachable only when html.Parse/ParseFragment is called.',
  },
  {
    cveId: 'CVE-2022-32149',
    ecosystem: 'golang',
    packageNames: ['golang.org/x/text', 'golang.org/x/text/language'],
    importModules: ['golang.org/x/text/language'],
    vulnerableSymbols: ['ParseAcceptLanguage', 'MatchStrings', 'language.ParseAcceptLanguage', 'language.MatchStrings'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Cap Accept-Language header length before language.ParseAcceptLanguage() & upgrade x/text >= v0.3.8',
    codeRefactorPatch: '- tags, _, _ := language.ParseAcceptLanguage(hdr)\n+ if len(hdr) > 256 { hdr = hdr[:256] }; tags, _, _ := language.ParseAcceptLanguage(hdr)',
    summary: 'golang.org/x/text/language ParseAcceptLanguage crafted header exhaustion (vex-bench & Go OSV).',
  },
  {
    cveId: 'CVE-2023-29401',
    ecosystem: 'golang',
    packageNames: ['github.com/gin-gonic/gin'],
    importModules: ['github.com/gin-gonic/gin'],
    vulnerableSymbols: ['Context.FileAttachment', 'FileAttachment'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    safeArgPatterns: ['filepath\\.Base'],
    codeRefactorTitle: 'Sanitize filename with filepath.Base() before c.FileAttachment() & upgrade gin >= v1.9.1',
    codeRefactorPatch: '- c.FileAttachment(path, filename)\n+ c.FileAttachment(path, filepath.Base(filename)) // and upgrade github.com/gin-gonic/gin >= v1.9.1',
    summary: 'Gin Context.FileAttachment Content-Disposition header injection / path manipulation.',
  },
  {
    cveId: 'CVE-2025-30204',
    ecosystem: 'golang',
    packageNames: ['github.com/golang-jwt/jwt', 'github.com/golang-jwt/jwt/v4', 'github.com/golang-jwt/jwt/v5'],
    importModules: ['github.com/golang-jwt/jwt'],
    vulnerableSymbols: ['Parse', 'ParseWithClaims', 'ParseUnverified', 'jwt.Parse', 'jwt.ParseWithClaims'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'AUTH_BYPASS',
    codeRefactorTitle: 'Bound Authorization token length before jwt.Parse() and upgrade golang-jwt/jwt >= v5.2.2',
    codeRefactorPatch: '+ if len(tokenStr) > 8192 { return nil, ErrTokenTooLarge }\n+ // Upgrade github.com/golang-jwt/jwt/v5 >= v5.2.2',
    summary: 'golang-jwt/jwt excessive memory allocation / token parsing flaw via Parse/ParseWithClaims.',
  },
  {
    cveId: 'CVE-2024-24786',
    ecosystem: 'golang',
    packageNames: ['google.golang.org/protobuf', 'google.golang.org/protobuf/encoding/protojson'],
    importModules: ['google.golang.org/protobuf/encoding/protojson'],
    vulnerableSymbols: ['protojson.Unmarshal', 'Unmarshal', 'UnmarshalOptions.Unmarshal'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Upgrade google.golang.org/protobuf >= v1.33.0 to fix protojson.Unmarshal infinite loop',
    codeRefactorPatch: '+ // Upgrade google.golang.org/protobuf >= v1.33.0 (only protojson.Unmarshal affected; binary proto.Unmarshal unaffected)',
    summary: 'google.golang.org/protobuf protojson.Unmarshal infinite loop on invalid Any JSON payloads.',
  },
  {
    cveId: 'CVE-2022-28948',
    ecosystem: 'golang',
    packageNames: ['gopkg.in/yaml.v3', 'gopkg.in/yaml.v2'],
    importModules: ['gopkg.in/yaml.v3', 'gopkg.in/yaml.v2'],
    vulnerableSymbols: ['yaml.Unmarshal', 'Unmarshal', 'Decoder.Decode', 'Decode'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'REMOTE_RCE',
    codeRefactorTitle: 'Upgrade gopkg.in/yaml.v3 >= v3.0.1 and bound YAML body size',
    codeRefactorPatch: '+ // Upgrade gopkg.in/yaml.v3 >= v3.0.1 and wrap reader with io.LimitReader',
    summary: 'go-yaml v3 Unmarshal/Decode crash on crafted alias/anchor payloads.',
  },
  {
    cveId: 'CVE-2024-24790',
    ecosystem: 'golang',
    packageNames: ['stdlib', 'go', 'net/netip'],
    importModules: ['net/netip'],
    vulnerableSymbols: ['Addr.IsPrivate', 'Addr.IsLoopback', 'Addr.IsLinkLocalUnicast', 'Addr.IsLinkLocalMulticast', 'IsPrivate', 'IsLoopback', 'IsLinkLocalUnicast', 'IsLinkLocalMulticast'],
    invocationModel: 'DIRECT_SYMBOL',
    exploitClass: 'SSRF_IMDS',
    safeArgPatterns: ['Unmap\\(\\)'],
    codeRefactorTitle: 'Call addr.Unmap() before netip.Addr.IsPrivate()/IsLoopback() SSRF checks & upgrade Go >= 1.22.4',
    codeRefactorPatch: '- if addr.IsPrivate() || addr.IsLoopback() { return ErrBlocked }\n+ addr = addr.Unmap()\n+ if addr.IsPrivate() || addr.IsLoopback() { return ErrBlocked }',
    summary: 'Go net/netip IPv4-mapped IPv6 bypass (::ffff:169.254.169.254 / ::ffff:127.0.0.1) in SSRF guards.',
  },
];

export const VULN_SYMBOL_MAP: ReadonlyMap<string, VulnSymbolRule> = new Map(
  VULN_SYMBOL_RULES.map((r) => [r.cveId.toUpperCase(), r])
);

function inferExploitClassFromOsv(advisory: Record<string, unknown>): CveExploitClass {
  const summary = `${String(advisory.summary ?? '')} ${String(advisory.details ?? '')}`.toLowerCase();
  if (/denial of service|\bdos\b|infinite loop|exhaustion|rapid reset/.test(summary) && !/rce|remote code|bypass|ssrf/.test(summary)) {
    return 'DOS_ONLY';
  }
  if (/ssrf|server-side request forgery|metadata|loopback|isprivate/.test(summary)) {
    return 'SSRF_IMDS';
  }
  if (/auth|bypass|authentication|authorization|jwt|signature|privilege/.test(summary)) {
    return 'AUTH_BYPASS';
  }
  return 'REMOTE_RCE';
}

/**
 * Automatically extracts Go Vulnerability Database (`vuln.go.dev`) OSV function symbols
 * from `affected[].ecosystem_specific.imports[].{path, symbols[]}` with zero external tooling.
 */
export function extractGoOsvSymbols(
  osvAdvisories: Array<Record<string, unknown>>
): VulnSymbolRule[] {
  const extracted: VulnSymbolRule[] = [];
  if (!Array.isArray(osvAdvisories) || osvAdvisories.length === 0) return extracted;

  for (const adv of osvAdvisories) {
    if (!adv || typeof adv !== 'object') continue;
    const rawId = String(adv.id ?? '').trim().toUpperCase();
    const aliases = Array.isArray(adv.aliases)
      ? adv.aliases.map((a) => String(a ?? '').trim().toUpperCase())
      : [];
    const canonicalCve = aliases.find((a) => /^CVE-\d{4}-\d{4,}$/.test(a)) ?? rawId;
    if (!canonicalCve) continue;

    const affected = Array.isArray(adv.affected) ? (adv.affected as Array<Record<string, unknown>>) : [];
    const packageNames = new Set<string>();
    const importModules = new Set<string>();
    const symbols = new Set<string>();

    for (const aff of affected) {
      const pkg = aff?.package as Record<string, unknown> | undefined;
      const eco = String(pkg?.ecosystem ?? '').toLowerCase();
      if (eco && eco !== 'go' && eco !== 'golang') continue;
      const pkgName = String(pkg?.name ?? '').trim();
      if (pkgName) packageNames.add(pkgName);

      const ecoSpec = aff?.ecosystem_specific as Record<string, unknown> | undefined;
      const imports = Array.isArray(ecoSpec?.imports)
        ? (ecoSpec.imports as Array<Record<string, unknown>>)
        : [];
      for (const imp of imports) {
        const modPath = String(imp?.path ?? '').trim();
        if (modPath) importModules.add(modPath);
        const syms = Array.isArray(imp?.symbols) ? (imp.symbols as unknown[]) : [];
        for (const s of syms) {
          const sym = String(s ?? '').trim();
          if (!sym) continue;
          symbols.add(sym);
          // Also index bare method name for `Type.Method` Go OSV symbols
          const dotIdx = sym.lastIndexOf('.');
          if (dotIdx > 0 && dotIdx < sym.length - 1) {
            symbols.add(sym.slice(dotIdx + 1));
          }
        }
      }
    }

    if (importModules.size === 0 || symbols.size === 0) continue;

    const firstPkg = [...packageNames][0] ?? [...importModules][0];
    const firstSym = [...symbols][0];
    const invocationModel: VulnInvocationModel = 'DIRECT_SYMBOL';
    extracted.push({
      cveId: canonicalCve,
      ecosystem: 'golang',
      packageNames: [...packageNames],
      importModules: [...importModules],
      vulnerableSymbols: [...symbols],
      invocationModel,
      exploitClass: inferExploitClassFromOsv(adv),
      codeRefactorTitle: `Refactor or guard call to ${firstPkg} ${firstSym}() (${canonicalCve})`,
      codeRefactorPatch: `+ // Replace or sanitize untrusted input reaching ${firstPkg}.${firstSym} and upgrade module (${canonicalCve})`,
      summary: String(adv.summary ?? `Go OSV vulnerable symbol rule for ${canonicalCve}`),
    });
  }

  return extracted;
}

/**
 * Merges the 52 curated primary-source rules with dynamically extracted Go OSV symbol rules.
 * If an OSV advisory enriches an already-curated Go CVE, its symbols/modules are unioned in
 * while preserving our curated safe-argument anti-FP guards and refactor patches.
 */
export function getMergedVulnSymbolRules(
  osvAdvisories?: Array<Record<string, unknown>>
): Map<string, VulnSymbolRule> {
  const merged = new Map<string, VulnSymbolRule>();
  for (const r of VULN_SYMBOL_RULES) {
    merged.set(r.cveId.toUpperCase(), r);
  }
  if (osvAdvisories && osvAdvisories.length > 0) {
    for (const osvRule of extractGoOsvSymbols(osvAdvisories)) {
      const key = osvRule.cveId.toUpperCase();
      const existing = merged.get(key);
      if (existing) {
        merged.set(key, {
          ...existing,
          packageNames: [...new Set([...existing.packageNames, ...osvRule.packageNames])],
          importModules: [...new Set([...existing.importModules, ...osvRule.importModules])],
          vulnerableSymbols: [...new Set([...existing.vulnerableSymbols, ...osvRule.vulnerableSymbols])],
        });
      } else {
        merged.set(key, osvRule);
      }
    }
  }
  return merged;
}

/**
 * Evaluates zero-FP safe-argument and file-level safety guards for a candidate vulnerable call site.
 * Returns `true` when the invocation is demonstrably safe (must NOT trigger a vulnerable finding).
 */
export function isCallSafeByArgs(
  rule: VulnSymbolRule,
  argSnippet: string,
  fileContent?: string
): boolean {
  const hints = VULN_RULE_MATCH_HINTS[rule.cveId.toUpperCase()];

  // If a CVE requires a file/class-level unsafe toggle (e.g., Jackson default typing) and it's absent -> safe!
  if (hints?.requiredFilePatterns && hints.requiredFilePatterns.length > 0 && fileContent) {
    const hasRequired = hints.requiredFilePatterns.some((pat) => new RegExp(pat).test(fileContent));
    if (!hasRequired) return true;
  }

  // If a file-level hardening control neutralizes the sink (e.g., XStream.setupDefaultSecurity) -> safe!
  if (hints?.safeFilePatterns && hints.safeFilePatterns.length > 0 && fileContent) {
    if (hints.safeFilePatterns.some((pat) => new RegExp(pat).test(fileContent))) {
      return true;
    }
  }

  if (rule.safeArgPatterns && rule.safeArgPatterns.length > 0) {
    const trimmed = argSnippet.trim();
    for (const pat of rule.safeArgPatterns) {
      if (new RegExp(pat).test(trimmed)) {
        return true;
      }
    }
  }

  return false;
}
