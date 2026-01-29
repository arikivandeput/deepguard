/**
 * AmISafe - Security Scanner
 *
 * Comprehensive security scanner that analyzes code for vulnerabilities
 * categorized by: Frontend, Middleware, Backend, Database, Data Protection,
 * and Configuration security issues.
 */

const fs = require('fs');
const path = require('path');
const { glob } = require('glob');

// Security rules organized by category
const SECURITY_RULES = {
  frontend: {
    name: 'Frontend Security',
    icon: '🖥️',
    rules: [
      {
        id: 'CORS_WILDCARD',
        name: 'CORS Wildcard Origin',
        severity: 'HIGH',
        pattern: /Access-Control-Allow-Origin['":\s]*\*/gi,
        description: 'Wildcard CORS allows any origin to access your API, potentially exposing sensitive data.',
        recommendation: 'Specify exact allowed origins instead of using wildcard (*). Use a whitelist of trusted domains.'
      },
      {
        id: 'XSS_INNERHTML',
        name: 'Potential XSS via innerHTML',
        severity: 'HIGH',
        pattern: /\.innerHTML\s*=|\.outerHTML\s*=/gi,
        description: 'Using innerHTML with untrusted data can lead to Cross-Site Scripting (XSS) attacks.',
        recommendation: 'Use textContent for plain text, or sanitize HTML using DOMPurify before insertion.'
      },
      {
        id: 'XSS_DOCUMENT_WRITE',
        name: 'Dangerous document.write()',
        severity: 'HIGH',
        pattern: /document\.write\s*\(/gi,
        description: 'document.write() can be exploited for XSS attacks and causes performance issues.',
        recommendation: 'Use DOM manipulation methods like createElement() and appendChild() instead.'
      },
      {
        id: 'EVAL_USAGE',
        name: 'Dangerous eval() Usage',
        severity: 'CRITICAL',
        pattern: /\beval\s*\(|new\s+Function\s*\(/gi,
        description: 'eval() executes arbitrary code and is a major security risk for code injection attacks.',
        recommendation: 'Avoid eval() entirely. Use JSON.parse() for JSON data, or refactor to avoid dynamic code execution.'
      },
      {
        id: 'UNSAFE_HREF',
        name: 'Potential JavaScript Protocol XSS',
        severity: 'MEDIUM',
        pattern: /href\s*=\s*['"]?javascript:/gi,
        description: 'JavaScript protocol in href can execute arbitrary code when clicked.',
        recommendation: 'Validate and sanitize URLs. Only allow http:// and https:// protocols.'
      },
      {
        id: 'DOM_BASED_XSS',
        name: 'DOM-based XSS Risk',
        severity: 'HIGH',
        pattern: /location\.(hash|search|href)|document\.(URL|documentURI|referrer)/gi,
        description: 'Using URL parameters directly without sanitization can lead to DOM-based XSS.',
        recommendation: 'Always sanitize and validate URL-derived data before use in DOM operations.'
      },
      {
        id: 'POSTMESSAGE_NOORIGIN',
        name: 'PostMessage without Origin Check',
        severity: 'MEDIUM',
        pattern: /addEventListener\s*\(\s*['"]message['"]/gi,
        description: 'postMessage listeners without origin validation can receive malicious messages.',
        recommendation: 'Always verify event.origin matches expected trusted origins before processing messages.'
      },
      {
        id: 'INSECURE_COOKIE',
        name: 'Insecure Cookie Settings',
        severity: 'MEDIUM',
        pattern: /document\.cookie\s*=/gi,
        description: 'Client-side cookie manipulation may lack Secure, HttpOnly, or SameSite attributes.',
        recommendation: 'Set cookies server-side with Secure, HttpOnly, and SameSite=Strict attributes.'
      },
      {
        id: 'OPEN_REDIRECT',
        name: 'Open Redirect Vulnerability',
        severity: 'MEDIUM',
        pattern: /window\.location\s*=|location\.href\s*=|location\.replace\s*\(/gi,
        description: 'Redirecting to user-controlled URLs can lead to phishing attacks.',
        recommendation: 'Validate redirect URLs against a whitelist. Never redirect to user-supplied URLs directly.'
      },
      {
        id: 'INSECURE_IFRAME',
        name: 'Insecure iFrame Usage',
        severity: 'MEDIUM',
        pattern: /<iframe[^>]*src\s*=\s*['"][^'"]*['"]/gi,
        description: 'iFrames can be used for clickjacking if not properly secured.',
        recommendation: 'Use sandbox attribute and X-Frame-Options header. Validate iframe sources.'
      },
      {
        id: 'LOCALSTORAGE_SENSITIVE',
        name: 'Sensitive Data in localStorage',
        severity: 'HIGH',
        pattern: /localStorage\.(setItem|getItem)\s*\(\s*['"][^'"]*(?:token|password|secret|key|auth|session)[^'"]*['"]/gi,
        description: 'Storing sensitive data in localStorage is vulnerable to XSS attacks.',
        recommendation: 'Use HttpOnly cookies for tokens. Avoid storing sensitive data client-side.'
      },
      {
        id: 'INSECURE_WEBSOCKET',
        name: 'Insecure WebSocket Connection',
        severity: 'MEDIUM',
        pattern: /new\s+WebSocket\s*\(\s*['"]ws:/gi,
        description: 'Using unencrypted WebSocket (ws://) exposes data to interception.',
        recommendation: 'Use secure WebSocket (wss://) for all connections.'
      },
      {
        id: 'DANGEROUSLY_SET_HTML',
        name: 'React dangerouslySetInnerHTML',
        severity: 'HIGH',
        pattern: /dangerouslySetInnerHTML/gi,
        description: 'dangerouslySetInnerHTML bypasses React XSS protections.',
        recommendation: 'Sanitize content with DOMPurify before using dangerouslySetInnerHTML.'
      },
      {
        id: 'V_HTML_DIRECTIVE',
        name: 'Vue v-html Directive',
        severity: 'HIGH',
        pattern: /v-html\s*=/gi,
        description: 'v-html renders raw HTML and is vulnerable to XSS.',
        recommendation: 'Use v-text for plain text or sanitize HTML before rendering.'
      },
      {
        id: 'ANGULAR_BYPASS_SECURITY',
        name: 'Angular Security Bypass',
        severity: 'CRITICAL',
        pattern: /bypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)/gi,
        description: 'Bypassing Angular sanitization can lead to XSS vulnerabilities.',
        recommendation: 'Avoid bypassing sanitization. If necessary, validate input thoroughly.'
      }
    ]
  },

  middleware: {
    name: 'Middleware Security',
    icon: '🔗',
    rules: [
      {
        id: 'NO_HELMET',
        name: 'Missing Security Headers',
        severity: 'MEDIUM',
        pattern: /require\s*\(\s*['"]express['"]\s*\)|from\s+['"]express['"]/gi,
        antiPattern: /require\s*\(\s*['"]helmet['"]\s*\)|from\s+['"]helmet['"]/gi,
        description: 'Express app detected without Helmet middleware for security headers.',
        recommendation: 'Use helmet() middleware to set security headers like X-Frame-Options, X-XSS-Protection, etc.'
      },
      {
        id: 'NO_RATE_LIMIT',
        name: 'Missing Rate Limiting',
        severity: 'MEDIUM',
        pattern: /app\.(get|post|put|delete|patch)\s*\(/gi,
        antiPattern: /rateLimit|rate-limit|express-rate-limit|slowDown/gi,
        description: 'API endpoints without rate limiting are vulnerable to brute force and DoS attacks.',
        recommendation: 'Implement rate limiting using express-rate-limit or similar middleware.'
      },
      {
        id: 'SESSION_INSECURE',
        name: 'Insecure Session Configuration',
        severity: 'HIGH',
        pattern: /session\s*\(\s*\{[^}]*secret\s*:\s*['"][^'"]{1,20}['"]/gi,
        description: 'Session secret appears to be weak or hardcoded.',
        recommendation: 'Use a strong, random session secret from environment variables (32+ characters).'
      },
      {
        id: 'CORS_CREDENTIALS_WILDCARD',
        name: 'CORS with Credentials and Wildcard',
        severity: 'CRITICAL',
        pattern: /cors\s*\(\s*\{[^}]*(credentials\s*:\s*true[^}]*origin\s*:\s*['"]?\*|origin\s*:\s*['"]?\*[^}]*credentials\s*:\s*true)/gi,
        description: 'CORS with credentials and wildcard origin is a critical security vulnerability.',
        recommendation: 'Never use wildcard origin with credentials. Specify exact allowed origins.'
      },
      {
        id: 'BODY_PARSER_LIMIT',
        name: 'Missing Request Size Limit',
        severity: 'LOW',
        pattern: /bodyParser\.json\s*\(\s*\)|express\.json\s*\(\s*\)/gi,
        description: 'Body parser without size limit can be exploited for DoS attacks.',
        recommendation: 'Set a reasonable limit: express.json({ limit: "10kb" })'
      },
      {
        id: 'CSRF_MISSING',
        name: 'Missing CSRF Protection',
        severity: 'HIGH',
        pattern: /app\.post\s*\(|app\.put\s*\(|app\.delete\s*\(/gi,
        antiPattern: /csrf|csurf|csrfToken|_csrf/gi,
        description: 'State-changing endpoints may lack CSRF protection.',
        recommendation: 'Implement CSRF tokens for all state-changing requests using csurf or similar.'
      },
      {
        id: 'NO_INPUT_VALIDATION',
        name: 'Missing Input Validation',
        severity: 'MEDIUM',
        pattern: /req\.(body|params|query)\./gi,
        antiPattern: /joi|yup|validator|express-validator|celebrate|zod/gi,
        description: 'Request parameters used without validation library.',
        recommendation: 'Use validation libraries like Joi, Yup, or express-validator for all inputs.'
      },
      {
        id: 'GRAPHQL_INTROSPECTION',
        name: 'GraphQL Introspection Enabled',
        severity: 'LOW',
        pattern: /introspection\s*:\s*true/gi,
        description: 'GraphQL introspection exposes your entire API schema.',
        recommendation: 'Disable introspection in production: introspection: process.env.NODE_ENV !== "production"'
      },
      {
        id: 'GRAPHQL_DEPTH_LIMIT',
        name: 'GraphQL Missing Depth Limit',
        severity: 'MEDIUM',
        pattern: /ApolloServer|graphqlHTTP|createHandler/gi,
        antiPattern: /depthLimit|queryComplexity|costAnalysis/gi,
        description: 'GraphQL without query depth limits is vulnerable to DoS attacks.',
        recommendation: 'Implement query depth limiting and complexity analysis.'
      },
      {
        id: 'MISSING_AUTH_MIDDLEWARE',
        name: 'Unprotected Route',
        severity: 'HIGH',
        pattern: /router\.(get|post|put|delete|patch)\s*\(\s*['"][^'"]+['"]\s*,\s*async?\s*\(?/gi,
        antiPattern: /authenticate|isAuthenticated|requireAuth|protect|authorize|passport/gi,
        description: 'Route may lack authentication middleware.',
        recommendation: 'Apply authentication middleware to all protected routes.'
      }
    ]
  },

  backend: {
    name: 'Backend Security',
    icon: '⚙️',
    rules: [
      {
        id: 'COMMAND_INJECTION',
        name: 'Command Injection Risk',
        severity: 'CRITICAL',
        pattern: /exec\s*\(|execSync\s*\(|spawn\s*\(|spawnSync\s*\(|execFile\s*\(/gi,
        description: 'Shell command execution with potential user input can lead to command injection.',
        recommendation: 'Avoid shell commands with user input. If necessary, use parameterized commands and strict input validation.'
      },
      {
        id: 'PATH_TRAVERSAL',
        name: 'Path Traversal Vulnerability',
        severity: 'HIGH',
        pattern: /readFile|writeFile|readFileSync|writeFileSync|createReadStream|createWriteStream/gi,
        secondaryPattern: /\.\.\//,
        description: 'File operations may be vulnerable to path traversal attacks.',
        recommendation: 'Use path.resolve() and validate paths against a whitelist. Never use user input directly in file paths.'
      },
      {
        id: 'UNSAFE_REGEX',
        name: 'ReDoS Vulnerable Regex',
        severity: 'MEDIUM',
        pattern: /new\s+RegExp\s*\([^)]*\+/gi,
        description: 'Dynamic regex construction may be vulnerable to Regular Expression Denial of Service.',
        recommendation: 'Use static regex patterns. Validate and limit input length for dynamic patterns.'
      },
      {
        id: 'UNSAFE_DESERIALIZATION',
        name: 'Unsafe Deserialization',
        severity: 'CRITICAL',
        pattern: /serialize-javascript|node-serialize|js-yaml\.load\s*\(|unserialize|yaml\.load\s*\(/gi,
        description: 'Deserializing untrusted data can lead to remote code execution.',
        recommendation: 'Use safe parsing methods like yaml.safeLoad() and never deserialize untrusted input.'
      },
      {
        id: 'PROTOTYPE_POLLUTION',
        name: 'Prototype Pollution Risk',
        severity: 'HIGH',
        pattern: /Object\.assign\s*\([^,]+,\s*(req\.|request\.|params|body|query)|\.merge\s*\(|\.extend\s*\(|lodash\.merge|_\.merge/gi,
        description: 'Merging user input into objects can lead to prototype pollution attacks.',
        recommendation: 'Validate object keys before merging. Use Object.create(null) for dictionaries.'
      },
      {
        id: 'SSRF_RISK',
        name: 'Server-Side Request Forgery',
        severity: 'HIGH',
        pattern: /(axios|fetch|request|got|http\.get|https\.get)\s*\([^)]*\+|url\s*:\s*[^'"]+\+/gi,
        description: 'Dynamic URL construction with user input can lead to SSRF attacks.',
        recommendation: 'Validate URLs against a whitelist of allowed domains. Block internal IPs and localhost.'
      },
      {
        id: 'XXE_RISK',
        name: 'XML External Entity Risk',
        severity: 'HIGH',
        pattern: /xml2js|xmldom|DOMParser|parseXML|sax\.|libxmljs/gi,
        description: 'XML parsing may be vulnerable to XXE attacks.',
        recommendation: 'Disable external entities and DTD processing. Use secure XML parser configurations.'
      },
      {
        id: 'INSECURE_RANDOM',
        name: 'Insecure Random Number Generation',
        severity: 'MEDIUM',
        pattern: /Math\.random\s*\(\)/gi,
        description: 'Math.random() is not cryptographically secure.',
        recommendation: 'Use crypto.randomBytes() or crypto.randomUUID() for security-sensitive operations.'
      },
      {
        id: 'TEMPLATE_INJECTION',
        name: 'Template Injection Risk',
        severity: 'HIGH',
        pattern: /\.render\s*\([^)]*req\.|\.compile\s*\([^)]*req\.|ejs\.render|pug\.render|handlebars\.compile/gi,
        description: 'Using user input in templates can lead to Server-Side Template Injection.',
        recommendation: 'Never pass user input directly to template engines. Use parameterized templates.'
      },
      {
        id: 'LDAP_INJECTION',
        name: 'LDAP Injection Risk',
        severity: 'HIGH',
        pattern: /ldap\.(search|bind|add|modify)|ldapjs|activedirectory/gi,
        description: 'LDAP queries with user input may be vulnerable to injection.',
        recommendation: 'Escape special LDAP characters and validate input before queries.'
      },
      {
        id: 'TIMING_ATTACK',
        name: 'Timing Attack Vulnerability',
        severity: 'MEDIUM',
        pattern: /===\s*['"][^'"]+['"]|==\s*password|password\s*===?/gi,
        description: 'String comparison may be vulnerable to timing attacks.',
        recommendation: 'Use crypto.timingSafeEqual() for comparing secrets.'
      },
      {
        id: 'UNSAFE_FILE_UPLOAD',
        name: 'Unsafe File Upload',
        severity: 'HIGH',
        pattern: /multer|formidable|busboy|multiparty/gi,
        antiPattern: /fileFilter|mimetype|allowedTypes|validateFile/gi,
        description: 'File upload without validation can lead to arbitrary file upload attacks.',
        recommendation: 'Validate file types, sizes, and names. Store uploads outside webroot.'
      },
      {
        id: 'SUBPROCESS_SHELL',
        name: 'Subprocess with Shell',
        severity: 'HIGH',
        pattern: /shell\s*:\s*true|subprocess\.call.*shell\s*=\s*True|os\.system\s*\(/gi,
        description: 'Running subprocess with shell=true enables command injection.',
        recommendation: 'Avoid shell=true. Pass arguments as arrays instead of strings.'
      },
      {
        id: 'UNSAFE_REFLECTION',
        name: 'Unsafe Reflection/Dynamic Code',
        severity: 'HIGH',
        pattern: /require\s*\([^)]*\+|import\s*\([^)]*\+|__import__|getattr\s*\([^)]*,\s*[^'"]/gi,
        description: 'Dynamic module loading with user input can lead to code execution.',
        recommendation: 'Use a whitelist of allowed modules. Never use user input in require/import.'
      }
    ]
  },

  database: {
    name: 'Database Security',
    icon: '🗄️',
    rules: [
      {
        id: 'SQL_INJECTION',
        name: 'SQL Injection Vulnerability',
        severity: 'CRITICAL',
        pattern: /query\s*\(\s*['"`][^'"`]*\$\{|query\s*\(\s*['"`]\s*\+|execute\s*\(\s*['"`][^'"`]*\$\{|\.raw\s*\(\s*['"`][^'"`]*\$\{/gi,
        description: 'String concatenation in SQL queries can lead to SQL injection attacks.',
        recommendation: 'Use parameterized queries or prepared statements. Never concatenate user input into SQL.'
      },
      {
        id: 'NOSQL_INJECTION',
        name: 'NoSQL Injection Risk',
        severity: 'CRITICAL',
        pattern: /\.(find|findOne|update|delete|remove)\s*\(\s*\{[^}]*(req\.|request\.|params|body|query)/gi,
        description: 'Direct use of user input in NoSQL queries can lead to injection attacks.',
        recommendation: 'Validate and sanitize all query parameters. Use mongoose schema validation.'
      },
      {
        id: 'HARDCODED_DB_CREDS',
        name: 'Hardcoded Database Credentials',
        severity: 'CRITICAL',
        pattern: /mongodb(\+srv)?:\/\/[^:]+:[^@]+@|postgres:\/\/[^:]+:[^@]+@|mysql:\/\/[^:]+:[^@]+@|password\s*[:=]\s*['"][^'"]+['"]/gi,
        description: 'Database credentials are hardcoded in source code.',
        recommendation: 'Store credentials in environment variables or a secure secrets manager.'
      },
      {
        id: 'ORM_RAW_QUERY',
        name: 'Raw Query in ORM',
        severity: 'HIGH',
        pattern: /sequelize\.query|knex\.raw|prisma\.\$queryRaw|typeorm.*query\s*\(/gi,
        description: 'Raw queries in ORM bypass built-in protections and may be vulnerable.',
        recommendation: 'Use ORM query builders with parameterization. Avoid raw queries when possible.'
      },
      {
        id: 'EXCESSIVE_DATA_EXPOSURE',
        name: 'Excessive Data Exposure',
        severity: 'MEDIUM',
        pattern: /\.find\s*\(\s*\{\s*\}\s*\)|\.findAll\s*\(\s*\)|SELECT\s+\*/gi,
        description: 'Fetching all records or columns may expose sensitive data.',
        recommendation: 'Always limit fields returned and implement pagination. Use select() to specify fields.'
      },
      {
        id: 'REDIS_NO_AUTH',
        name: 'Redis Without Authentication',
        severity: 'HIGH',
        pattern: /redis\.createClient\s*\(\s*\)|new\s+Redis\s*\(\s*\)/gi,
        description: 'Redis connection without authentication credentials.',
        recommendation: 'Always use password authentication for Redis connections.'
      },
      {
        id: 'MASS_ASSIGNMENT',
        name: 'Mass Assignment Vulnerability',
        severity: 'HIGH',
        pattern: /\.create\s*\(\s*req\.body\s*\)|\.update\s*\(\s*req\.body\s*\)|new\s+\w+\s*\(\s*req\.body\s*\)/gi,
        description: 'Directly using request body in ORM can lead to mass assignment attacks.',
        recommendation: 'Whitelist allowed fields explicitly. Never pass entire request body to ORM.'
      },
      {
        id: 'UNVALIDATED_REDIRECT',
        name: 'Unvalidated Database Query',
        severity: 'MEDIUM',
        pattern: /where\s*:\s*\{[^}]*\[Op\./gi,
        antiPattern: /sanitize|validate|escape/gi,
        description: 'Sequelize operators with user input may be vulnerable.',
        recommendation: 'Validate and sanitize input before using in Sequelize operators.'
      }
    ]
  },

  dataProtection: {
    name: 'Data Protection',
    icon: '🔐',
    rules: [
      {
        id: 'PLAINTEXT_PASSWORD',
        name: 'Plaintext Password Storage',
        severity: 'CRITICAL',
        pattern: /password\s*[:=]\s*(req\.|request\.|params|body)|user\.password\s*=\s*[^b]|\.create\s*\([^)]*password\s*:/gi,
        antiPattern: /bcrypt|argon2|scrypt|pbkdf2|hashPassword|hash\s*\(/gi,
        description: 'Passwords may be stored without hashing.',
        recommendation: 'Always hash passwords using bcrypt or argon2 before storage. Never store plaintext passwords.'
      },
      {
        id: 'WEAK_HASHING',
        name: 'Weak Cryptographic Hash',
        severity: 'HIGH',
        pattern: /createHash\s*\(\s*['"]md5['"]|createHash\s*\(\s*['"]sha1['"]|MD5\s*\(|SHA1\s*\(/gi,
        description: 'MD5 and SHA1 are cryptographically weak and vulnerable to collision attacks.',
        recommendation: 'Use SHA-256 or stronger for integrity checks. Use bcrypt/argon2 for passwords.'
      },
      {
        id: 'SENSITIVE_DATA_LOGGING',
        name: 'Sensitive Data in Logs',
        severity: 'HIGH',
        pattern: /console\.(log|info|warn|error)\s*\([^)]*password|console\.(log|info|warn|error)\s*\([^)]*token|console\.(log|info|warn|error)\s*\([^)]*secret|console\.(log|info|warn|error)\s*\([^)]*credit/gi,
        description: 'Sensitive data may be exposed in application logs.',
        recommendation: 'Never log sensitive data. Implement log sanitization and use structured logging.'
      },
      {
        id: 'PII_EXPOSURE',
        name: 'Personal Data Exposure Risk',
        severity: 'MEDIUM',
        pattern: /email|phone|address|ssn|socialSecurity|dateOfBirth|creditCard/gi,
        contextRequired: true,
        description: 'Personal identifiable information (PII) detected. Ensure proper handling.',
        recommendation: 'Encrypt PII at rest and in transit. Implement data masking for logs and non-essential displays.'
      },
      {
        id: 'INSECURE_ENCRYPTION',
        name: 'Insecure Encryption Algorithm',
        severity: 'HIGH',
        pattern: /createCipher\s*\(|DES|RC4|Blowfish/gi,
        description: 'Using deprecated or weak encryption algorithms.',
        recommendation: 'Use AES-256-GCM or ChaCha20-Poly1305. Avoid deprecated createCipher(), use createCipheriv().'
      },
      {
        id: 'HARDCODED_KEY',
        name: 'Hardcoded Encryption Key',
        severity: 'CRITICAL',
        pattern: /createCipheriv\s*\([^)]*['"][a-fA-F0-9]{32,}['"]|encryptionKey\s*[:=]\s*['"][^'"]+['"]/gi,
        description: 'Encryption keys should never be hardcoded in source code.',
        recommendation: 'Use environment variables or a key management service (KMS) for encryption keys.'
      },
      {
        id: 'WEAK_PASSWORD_POLICY',
        name: 'Weak Password Requirements',
        severity: 'MEDIUM',
        pattern: /password.*length\s*[<>=]+\s*[1-7]\b|minLength\s*:\s*[1-7]\b/gi,
        description: 'Password policy allows weak passwords.',
        recommendation: 'Require minimum 8 characters, mix of upper/lower/numbers/symbols.'
      },
      {
        id: 'INSECURE_JWT_ALGO',
        name: 'Insecure JWT Algorithm',
        severity: 'CRITICAL',
        pattern: /algorithm\s*:\s*['"]none['"]|alg\s*:\s*['"]HS256['"]/gi,
        description: 'JWT using "none" or weak algorithm is vulnerable.',
        recommendation: 'Use RS256 or ES256 for JWT signing. Never allow "none" algorithm.'
      },
      {
        id: 'EXPOSED_STACK_TRACE',
        name: 'Exposed Error Stack Trace',
        severity: 'MEDIUM',
        pattern: /res\.(send|json)\s*\([^)]*\.stack|error\.stack/gi,
        description: 'Sending stack traces to clients exposes internal details.',
        recommendation: 'Log errors server-side but return generic messages to clients.'
      },
      {
        id: 'UNENCRYPTED_DATA_TRANSIT',
        name: 'Unencrypted Data in Transit',
        severity: 'HIGH',
        pattern: /http:\/\/(?!localhost|127\.0\.0\.1)/gi,
        description: 'Using HTTP instead of HTTPS exposes data in transit.',
        recommendation: 'Always use HTTPS for external communications.'
      }
    ]
  },

  configuration: {
    name: 'Configuration Security',
    icon: '⚙️',
    rules: [
      {
        id: 'HARDCODED_SECRET',
        name: 'Hardcoded Secret/API Key',
        severity: 'CRITICAL',
        pattern: /api[_-]?key\s*[:=]\s*['"][^'"]{10,}['"]|secret[_-]?key\s*[:=]\s*['"][^'"]{10,}['"]|auth[_-]?token\s*[:=]\s*['"][^'"]{10,}['"]/gi,
        description: 'API keys and secrets are hardcoded in the source code.',
        recommendation: 'Store secrets in environment variables or a secrets manager like HashiCorp Vault.'
      },
      {
        id: 'AWS_CREDENTIALS',
        name: 'Exposed AWS Credentials',
        severity: 'CRITICAL',
        pattern: /AKIA[0-9A-Z]{16}|aws_access_key_id\s*[:=]|aws_secret_access_key\s*[:=]/gi,
        description: 'AWS credentials detected in source code.',
        recommendation: 'Use IAM roles, AWS Secrets Manager, or environment variables. Never commit credentials.'
      },
      {
        id: 'PRIVATE_KEY',
        name: 'Private Key in Code',
        severity: 'CRITICAL',
        pattern: /-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|-----BEGIN PGP PRIVATE KEY/gi,
        description: 'Private cryptographic key found in source code.',
        recommendation: 'Store private keys in secure key management systems. Never commit keys to version control.'
      },
      {
        id: 'JWT_SECRET',
        name: 'Hardcoded JWT Secret',
        severity: 'CRITICAL',
        pattern: /jwt\.sign\s*\([^)]*['"][^'"]{5,}['"]|jsonwebtoken.*secret\s*[:=]\s*['"][^'"]+['"]/gi,
        description: 'JWT secret is hardcoded in the source code.',
        recommendation: 'Store JWT secrets in environment variables. Use strong, random secrets (256+ bits).'
      },
      {
        id: 'DEBUG_ENABLED',
        name: 'Debug Mode Enabled',
        severity: 'MEDIUM',
        pattern: /DEBUG\s*[:=]\s*['"]?true|debug\s*:\s*true|NODE_ENV\s*[:=!]=\s*['"]development['"]/gi,
        description: 'Debug mode may be enabled in production, exposing sensitive information.',
        recommendation: 'Ensure DEBUG is disabled in production. Use environment-specific configurations.'
      },
      {
        id: 'HTTPS_DISABLED',
        name: 'HTTPS/TLS Disabled',
        severity: 'HIGH',
        pattern: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0|https\..*verify\s*[:=]\s*false/gi,
        description: 'TLS certificate verification is disabled, enabling man-in-the-middle attacks.',
        recommendation: 'Never disable TLS verification in production. Fix certificate issues properly.'
      },
      {
        id: 'ENV_FILE_COMMITTED',
        name: '.env File Pattern',
        severity: 'HIGH',
        pattern: /^[A-Z_]+=.+$/gm,
        filePattern: /\.env$/,
        description: '.env file detected. Ensure it is not committed to version control.',
        recommendation: 'Add .env to .gitignore. Use .env.example for templates without actual values.'
      },
      {
        id: 'DOCKERFILE_SECRETS',
        name: 'Secrets in Dockerfile',
        severity: 'HIGH',
        pattern: /ENV\s+[A-Z_]*(PASSWORD|SECRET|KEY|TOKEN)[A-Z_]*\s*[:=]/gi,
        filePattern: /Dockerfile/,
        description: 'Secrets should not be set in Dockerfile ENV instructions.',
        recommendation: 'Use Docker secrets, build args with --secret, or runtime environment variables.'
      },
      {
        id: 'GCP_CREDENTIALS',
        name: 'Google Cloud Credentials',
        severity: 'CRITICAL',
        pattern: /GOOG[\w]*\s*[:=]|client_secret.*\.apps\.googleusercontent\.com|"type"\s*:\s*"service_account"/gi,
        description: 'Google Cloud credentials detected in source code.',
        recommendation: 'Use GCP service accounts and workload identity. Store credentials securely.'
      },
      {
        id: 'AZURE_CREDENTIALS',
        name: 'Azure Credentials Exposed',
        severity: 'CRITICAL',
        pattern: /AZURE_[A-Z_]*\s*[:=]\s*['"][^'"]+['"]|AccountKey\s*=|SharedAccessSignature=/gi,
        description: 'Azure credentials detected in source code.',
        recommendation: 'Use Azure Managed Identity or Key Vault for credential management.'
      },
      {
        id: 'STRIPE_KEY',
        name: 'Stripe API Key Exposed',
        severity: 'CRITICAL',
        pattern: /sk_live_[a-zA-Z0-9]{24,}|rk_live_[a-zA-Z0-9]{24,}/gi,
        description: 'Stripe live API key found in source code.',
        recommendation: 'Store Stripe keys in environment variables. Use restricted keys when possible.'
      },
      {
        id: 'SLACK_TOKEN',
        name: 'Slack Token Exposed',
        severity: 'HIGH',
        pattern: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}/gi,
        description: 'Slack token found in source code.',
        recommendation: 'Store Slack tokens securely. Rotate compromised tokens immediately.'
      },
      {
        id: 'GITHUB_TOKEN',
        name: 'GitHub Token Exposed',
        severity: 'CRITICAL',
        pattern: /ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}/gi,
        description: 'GitHub personal access token found in source code.',
        recommendation: 'Use GitHub Apps or environment variables. Revoke exposed tokens immediately.'
      },
      {
        id: 'SENDGRID_KEY',
        name: 'SendGrid API Key Exposed',
        severity: 'HIGH',
        pattern: /SG\.[a-zA-Z0-9_-]{22}\.[a-zA-Z0-9_-]{43}/gi,
        description: 'SendGrid API key found in source code.',
        recommendation: 'Store email service keys in environment variables.'
      },
      {
        id: 'TWILIO_CREDENTIALS',
        name: 'Twilio Credentials Exposed',
        severity: 'HIGH',
        pattern: /twilio.*sid\s*[:=]|twilio.*token\s*[:=]|AC[a-f0-9]{32}/gi,
        description: 'Twilio credentials found in source code.',
        recommendation: 'Store Twilio credentials in environment variables.'
      },
      {
        id: 'FIREBASE_CONFIG',
        name: 'Firebase Config Exposed',
        severity: 'MEDIUM',
        pattern: /apiKey\s*:\s*['"]AIza[a-zA-Z0-9_-]{35}['"]/gi,
        description: 'Firebase API key found in client code.',
        recommendation: 'Restrict Firebase API key by app and use security rules.'
      },
      {
        id: 'VERBOSE_ERRORS',
        name: 'Verbose Error Messages',
        severity: 'LOW',
        pattern: /app\.use\s*\([^)]*err[^)]*res\.(send|json)\s*\(\s*err/gi,
        description: 'Error handler may expose sensitive information.',
        recommendation: 'Return generic error messages in production.'
      }
    ]
  }
};

// File extensions to scan
const SCANNABLE_EXTENSIONS = [
  '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs',
  '.py', '.rb', '.php', '.java', '.go', '.rs',
  '.vue', '.svelte', '.html', '.htm',
  '.json', '.yaml', '.yml', '.toml',
  '.sh', '.bash', '.env', '.env.*',
  'Dockerfile', 'docker-compose.yml', 'docker-compose.yaml'
];

// Directories to skip
const SKIP_DIRECTORIES = [
  'node_modules', '.git', 'dist', 'build', 'coverage',
  '__pycache__', '.pytest_cache', 'venv', 'env',
  '.next', '.nuxt', '.output', 'vendor', 'target'
];

class SecurityScanner {
  constructor() {
    this.cancelled = false;
  }

  /**
   * Scan a directory for security vulnerabilities
   * @param {string} folderPath - Path to scan
   * @param {Function} progressCallback - Progress update callback
   * @returns {Promise<Object>} Scan results
   */
  async scan(folderPath, progressCallback) {
    this.cancelled = false;
    const startTime = Date.now();

    // Initialize results structure
    const results = {
      summary: {
        totalFiles: 0,
        scannedFiles: 0,
        totalIssues: 0,
        bySeverity: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
        byCategory: {}
      },
      categories: {},
      scanTime: 0,
      folderPath
    };

    // Initialize categories
    for (const [key, category] of Object.entries(SECURITY_RULES)) {
      results.categories[key] = {
        name: category.name,
        icon: category.icon,
        issues: [],
        issueCount: 0
      };
      results.summary.byCategory[key] = 0;
    }

    try {
      // Get all files
      progressCallback({ stage: 'discovery', message: 'Discovering files...' });

      const files = await this.getFiles(folderPath);
      results.summary.totalFiles = files.length;

      progressCallback({
        stage: 'scanning',
        message: `Found ${files.length} files to scan`,
        total: files.length,
        current: 0
      });

      // Scan all files
      for (let i = 0; i < files.length; i++) {
        if (this.cancelled) {
          break;
        }

        const file = files[i];
        const relativePath = path.relative(folderPath, file);

        this.scanFileSync(file, relativePath, results);
        results.summary.scannedFiles++;

        // Yield to event loop every 100 files to stay responsive
        if (i % 100 === 0) {
          await this.yieldToEventLoop();
        }
      }

      // Calculate scan time
      results.scanTime = ((Date.now() - startTime) / 1000).toFixed(2);

      progressCallback({
        stage: 'complete',
        message: `Scan complete. Found ${results.summary.totalIssues} issues.`,
        percent: 100
      });

      return results;
    } catch (error) {
      progressCallback({ stage: 'error', message: error.message });
      throw error;
    }
  }

  /**
   * Get all scannable files in a directory
   * @param {string} folderPath - Base folder path
   * @returns {Promise<string[]>} Array of file paths
   */
  async getFiles(folderPath) {
    const patterns = SCANNABLE_EXTENSIONS.map(ext => {
      if (ext.startsWith('.')) {
        return `**/*${ext}`;
      }
      return `**/${ext}`;
    });

    const ignorePatterns = SKIP_DIRECTORIES.map(dir => `**/${dir}/**`);

    const files = await glob(patterns, {
      cwd: folderPath,
      absolute: true,
      nodir: true,
      ignore: ignorePatterns
    });

    return files;
  }

  /**
   * Scan a single file for security issues (synchronous for performance)
   * @param {string} filePath - Absolute file path
   * @param {string} relativePath - Relative file path for display
   * @param {Object} results - Results object to update
   */
  scanFileSync(filePath, relativePath, results) {
    try {
      const content = fs.readFileSync(filePath, 'utf-8');
      const lines = content.split('\n');

      for (const [categoryKey, category] of Object.entries(SECURITY_RULES)) {
        for (const rule of category.rules) {
          // Check file pattern if specified
          if (rule.filePattern && !rule.filePattern.test(relativePath)) {
            continue;
          }

          // Find matches
          const matches = this.findMatches(content, lines, rule);

          for (const match of matches) {
            // Check anti-pattern (if rule has it)
            if (rule.antiPattern) {
              if (rule.antiPattern.test(content)) {
                continue; // Skip if anti-pattern is present (mitigation found)
              }
            }

            const issue = {
              id: rule.id,
              name: rule.name,
              severity: rule.severity,
              file: relativePath,
              line: match.line,
              column: match.column,
              code: match.code,
              description: rule.description,
              recommendation: rule.recommendation
            };

            results.categories[categoryKey].issues.push(issue);
            results.categories[categoryKey].issueCount++;
            results.summary.totalIssues++;
            results.summary.bySeverity[rule.severity]++;
            results.summary.byCategory[categoryKey]++;
          }
        }
      }
    } catch (error) {
      // Skip files that can't be read
      console.error(`Error scanning ${filePath}:`, error.message);
    }
  }

  /**
   * Find pattern matches in file content
   * @param {string} content - File content
   * @param {string[]} lines - Array of lines
   * @param {Object} rule - Security rule
   * @returns {Array} Array of matches
   */
  findMatches(content, lines, rule) {
    const matches = [];
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let match;

    while ((match = regex.exec(content)) !== null) {
      // Calculate line number
      const beforeMatch = content.substring(0, match.index);
      const lineNumber = (beforeMatch.match(/\n/g) || []).length + 1;
      const lineStart = beforeMatch.lastIndexOf('\n') + 1;
      const column = match.index - lineStart + 1;

      // Get the code context (the line containing the match)
      const codeLine = lines[lineNumber - 1] || '';

      matches.push({
        line: lineNumber,
        column,
        code: codeLine.trim().substring(0, 100)
      });

      // Prevent infinite loops
      if (match.index === regex.lastIndex) {
        regex.lastIndex++;
      }
    }

    return matches;
  }

  /**
   * Cancel the current scan
   */
  cancel() {
    this.cancelled = true;
  }

  /**
   * Yield to event loop to prevent blocking
   */
  yieldToEventLoop() {
    return new Promise(resolve => setImmediate(resolve));
  }
}

module.exports = { SecurityScanner, SECURITY_RULES };
