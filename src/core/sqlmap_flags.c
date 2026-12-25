#include "sqlhelm.h"
#include <string.h>

/*
 * Central sqlmap flag registry.
 * Source of truth: official sqlmap 1.10.x `sqlmap -hh` output and documentation.
 * To support new sqlmap releases, append entries here; every screen renders
 * controls from this table automatically.
 */

#define TGT FLAG_CAT_TARGET
#define REQ FLAG_CAT_REQUEST
#define OPT FLAG_CAT_OPTIMIZATION
#define INJ FLAG_CAT_INJECTION
#define DET FLAG_CAT_DETECTION
#define ENUM FLAG_CAT_ENUMERATION
#define GEN FLAG_CAT_GENERAL
#define MISC FLAG_CAT_MISC
#define FOS FLAG_CAT_FILE_OS

#define B(fid, s, l, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .description = desc, .category = cat, .type = FLAG_BOOL, .is_bool = TRUE, .takes_arg = FALSE }
#define BX(fid, s, l, cat, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .description = desc, .category = cat, .type = FLAG_BOOL, .is_bool = TRUE, .takes_arg = FALSE, __VA_ARGS__ }
#define S(fid, s, l, v, cat, def, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_STRING, .default_value = def, .takes_arg = TRUE }
#define SX(fid, s, l, v, cat, def, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_STRING, .default_value = def, .takes_arg = TRUE, __VA_ARGS__ }
#define SS(fid, s, l, v, cat, def, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_STRING, .default_value = def, .takes_arg = TRUE, .prefer_short = TRUE }
#define I(fid, s, l, v, cat, def, mn, mx, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_INT, .default_value = def, .takes_arg = TRUE, .int_min = mn, .int_max = mx }
#define IX(fid, s, l, v, cat, def, mn, mx, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_INT, .default_value = def, .takes_arg = TRUE, .int_min = mn, .int_max = mx, __VA_ARGS__ }
#define IS(fid, s, l, v, cat, def, mn, mx, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_INT, .default_value = def, .takes_arg = TRUE, .int_min = mn, .int_max = mx, .prefer_short = TRUE }
#define E(fid, s, l, v, cat, def, allow, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_ENUM, .default_value = def, .allowed = allow, .takes_arg = TRUE }
#define EX(fid, s, l, v, cat, def, allow, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_ENUM, .default_value = def, .allowed = allow, .takes_arg = TRUE, __VA_ARGS__ }
#define M(fid, s, l, v, cat, def, allow, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_MULTI_ENUM, .default_value = def, .allowed = allow, .takes_arg = TRUE }
#define MX(fid, s, l, v, cat, def, allow, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_MULTI_ENUM, .default_value = def, .allowed = allow, .takes_arg = TRUE, __VA_ARGS__ }
#define F(fid, s, l, v, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_FILE, .takes_arg = TRUE }
#define FX(fid, s, l, v, cat, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_FILE, .takes_arg = TRUE, __VA_ARGS__ }
#define FS(fid, s, l, v, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_FILE, .takes_arg = TRUE, .prefer_short = TRUE }
#define D(fid, s, l, v, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_DIR, .takes_arg = TRUE }
#define T(fid, s, l, v, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_MULTI_TEXT, .takes_arg = TRUE }
#define TX(fid, s, l, v, cat, desc, ...) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_MULTI_TEXT, .takes_arg = TRUE, __VA_ARGS__ }
#define SEC(fid, s, l, v, cat, desc) { .id = fid, .short_opt = s, .long_opt = l, .value_name = v, .description = desc, .category = cat, .type = FLAG_SECRET, .takes_arg = TRUE }

static const FlagDef registry[] = {
    /* ---------------- A. Target ---------------- */
    SX("url", "-u", "--url", "URL", TGT, NULL, "Target URL (e.g. \"http://www.site.com/vuln.php?id=1\")", .prefer_short = TRUE, .tooltip = "The authorized target URL. Scope Guard requires its host to be in the allowlist."),
    SS("direct", "-d", NULL, "CONNECTION_STRING", TGT, NULL, "Connection string for direct database connection"),
    FS("logfile", "-l", NULL, "LOGFILE", TGT, "Parse target(s) from Burp or WebScarab proxy log file"),
    FS("bulkfile", "-m", NULL, "BULKFILE", TGT, "Scan multiple targets given in a textual file"),
    FS("requestfile", "-r", NULL, "REQUESTFILE", TGT, "Load HTTP request from a file"),
    SX("googledork", "-g", NULL, "GOOGLEDORK", TGT, NULL, "Process Google dork results as target URLs", .tooltip = "Blocked by Scope Guard: Google dork targets cannot be pre-authorized in the allowlist."),
    FS("configfile", "-c", NULL, "CONFIGFILE", TGT, "Load options from a configuration INI file"),
    I("crawl", NULL, "--crawl", "CRAWLDEPTH", TGT, "0", 0, 10, "Crawl the website starting from the target URL to the given depth"),

    /* ---------------- B. Request ---------------- */
    SX("user-agent", "-A", "--user-agent", "AGENT", REQ, NULL, "HTTP User-Agent header value", .prefer_short = TRUE, .conflicts = "random-agent"),
    TX("header", "-H", "--header", "HEADER", REQ, "Extra header (e.g. \"X-Forwarded-For: 127.0.0.1\")", .prefer_short = TRUE, .repeatable = TRUE, .tooltip = "Extra HTTP header. Enter one header per line; each line is passed as a separate -H argument. Append * to a value to mark a custom injection point."),
    EX("method", NULL, "--method", "METHOD", REQ, "GET", "GET,POST,PUT,PATCH,DELETE,HEAD,OPTIONS,TRACE,CONNECT", "Force usage of given HTTP method (e.g. PUT)", .allow_custom = TRUE),
    S("data", NULL, "--data", "DATA", REQ, NULL, "Data string to be sent through POST (e.g. \"id=1\")"),
    S("param-del", NULL, "--param-del", "CHAR", REQ, NULL, "Character used for splitting parameter values (e.g. &)"),
    S("cookie", NULL, "--cookie", "COOKIE", REQ, NULL, "HTTP Cookie header value (e.g. \"PHPSESSID=a8d127e..\")"),
    S("cookie-del", NULL, "--cookie-del", "CHAR", REQ, NULL, "Character used for splitting cookie values (e.g. ;)"),
    F("live-cookies", NULL, "--live-cookies", "LIVE_COOKIES", REQ, "Live cookies file used for loading up-to-date values"),
    F("load-cookies", NULL, "--load-cookies", "COOKIE_FILE", REQ, "File containing cookies in Netscape/wget format"),
    B("drop-set-cookie", NULL, "--drop-set-cookie", REQ, "Ignore Set-Cookie header from response"),
    BX("http1.0", NULL, "--http1.0", REQ, "Use HTTP version 1.0 (old)", .conflicts = "http2"),
    BX("http2", NULL, "--http2", REQ, "Use HTTP version 2 (experimental)", .conflicts = "http1.0"),
    B("mobile", NULL, "--mobile", REQ, "Imitate smartphone through HTTP User-Agent header"),
    BX("random-agent", NULL, "--random-agent", REQ, "Use randomly selected HTTP User-Agent header value", .conflicts = "user-agent"),
    S("host", NULL, "--host", "HOST", REQ, NULL, "HTTP Host header value"),
    S("referer", NULL, "--referer", "REFERER", REQ, NULL, "HTTP Referer header value"),
    T("headers", NULL, "--headers", "HEADERS", REQ, "Extra headers (e.g. \"Accept-Language: fr\\nETag: 123\")"),
    EX("auth-type", NULL, "--auth-type", "AUTH_TYPE", REQ, "Basic", "Basic,Digest,Bearer,NTLM", "HTTP authentication type (Basic, Digest, Bearer, ...)", .allow_custom = TRUE),
    SEC("auth-cred", NULL, "--auth-cred", "AUTH_CRED", REQ, "HTTP authentication credentials (name:password)"),
    F("auth-file", NULL, "--auth-file", "AUTH_FILE", REQ, "HTTP authentication PEM cert/private key file"),
    S("abort-code", NULL, "--abort-code", "CODES", REQ, NULL, "Abort on (problematic) HTTP error code(s) (e.g. 401)"),
    S("ignore-code", NULL, "--ignore-code", "CODES", REQ, NULL, "Ignore (problematic) HTTP error code(s) (e.g. 401)"),
    B("ignore-proxy", NULL, "--ignore-proxy", REQ, "Ignore system default proxy settings"),
    B("ignore-redirects", NULL, "--ignore-redirects", REQ, "Ignore redirection attempts"),
    B("ignore-timeouts", NULL, "--ignore-timeouts", REQ, "Ignore connection timeouts"),
    S("proxy", NULL, "--proxy", "PROXY", REQ, NULL, "Use a proxy to connect to the target URL"),
    SEC("proxy-cred", NULL, "--proxy-cred", "PROXY_CRED", REQ, "Proxy authentication credentials (name:password)"),
    F("proxy-file", NULL, "--proxy-file", "PROXY_FILE", REQ, "Load proxy list from a file"),
    I("proxy-freq", NULL, "--proxy-freq", "PROXY_FREQ", REQ, "0", 0, 100000, "Requests between change of proxy from a given list"),
    BX("tor", NULL, "--tor", REQ, "Use Tor anonymity network", .conflicts = "proxy"),
    I("tor-port", NULL, "--tor-port", "TOR_PORT", REQ, "9050", 1, 65535, "Set Tor proxy port other than default"),
    EX("tor-type", NULL, "--tor-type", "TOR_TYPE", REQ, "SOCKS5", "HTTP,SOCKS4,SOCKS5", "Set Tor proxy type (HTTP, SOCKS4 or SOCKS5 (default))"),
    B("check-tor", NULL, "--check-tor", REQ, "Check to see if Tor is used properly"),
    S("delay", NULL, "--delay", "DELAY", REQ, NULL, "Delay in seconds between each HTTP request (decimals allowed)"),
    S("timeout", NULL, "--timeout", "TIMEOUT", REQ, "30", "Seconds to wait before timeout connection (default 30)"),
    I("retries", NULL, "--retries", "RETRIES", REQ, "3", 0, 20, "Retries when the connection timeouts (default 3)"),
    S("retry-on", NULL, "--retry-on", "RETRY_ON", REQ, NULL, "Retry request on regexp matching content (e.g. \"drop\")"),
    S("randomize", NULL, "--randomize", "RPARAM", REQ, NULL, "Randomly change value for given parameter(s)"),
    S("safe-url", NULL, "--safe-url", "SAFE_URL", REQ, NULL, "URL address to visit frequently during testing"),
    S("safe-post", NULL, "--safe-post", "SAFE_POST", REQ, NULL, "POST data to send to a safe URL"),
    F("safe-req", NULL, "--safe-req", "SAFE_REQ", REQ, "Load safe HTTP request from a file"),
    I("safe-freq", NULL, "--safe-freq", "SAFE_FREQ", REQ, "1", 0, 100000, "Regular requests between visits to a safe URL"),
    B("skip-urlencode", NULL, "--skip-urlencode", REQ, "Skip URL encoding of payload data"),
    B("skip-xmlencode", NULL, "--skip-xmlencode", REQ, "Skip safe encoding of payload data for SOAP/XML"),
    S("csrf-token", NULL, "--csrf-token", "CSRF_TOKEN", REQ, NULL, "Parameter used to hold anti-CSRF token"),
    S("csrf-url", NULL, "--csrf-url", "CSRF_URL", REQ, NULL, "URL address to visit for extraction of anti-CSRF token"),
    EX("csrf-method", NULL, "--csrf-method", "CSRF_METHOD", REQ, "GET", "GET,POST,HEAD", "HTTP method to use during anti-CSRF token page visit", .allow_custom = TRUE),
    S("csrf-data", NULL, "--csrf-data", "CSRF_DATA", REQ, NULL, "POST data to send during anti-CSRF token page visit"),
    I("csrf-retries", NULL, "--csrf-retries", "CSRF_RETRIES", REQ, "0", 0, 10, "Retries for anti-CSRF token retrieval (default 0)"),
    B("force-ssl", NULL, "--force-ssl", REQ, "Force usage of SSL/HTTPS"),
    B("chunked", NULL, "--chunked", REQ, "Use HTTP chunked transfer encoded (POST) requests"),
    B("hpp", NULL, "--hpp", REQ, "Use HTTP parameter pollution method"),
    SX("eval", NULL, "--eval", "EVALCODE", REQ, NULL, "Evaluate provided Python code before the request (e.g. \"import hashlib;id2=hashlib.md5(id).hexdigest()\")", .dangerous = TRUE, .tooltip = "Runs arbitrary local Python code inside sqlmap before each request. Blocked in Safe Mode."),

    /* ---------------- C. Optimization ---------------- */
    BX("optimize-all", "-o", NULL, OPT, "Turn on all optimization switches", .prefer_short = TRUE),
    B("predict-output", NULL, "--predict-output", OPT, "Predict common queries output"),
    B("keep-alive", NULL, "--keep-alive", OPT, "Use persistent HTTP(s) connections"),
    B("null-connection", NULL, "--null-connection", OPT, "Retrieve page length without actual HTTP response body"),
    I("threads", NULL, "--threads", "THREADS", OPT, "1", 1, 10, "Max number of concurrent HTTP(s) requests (default 1)"),

    /* ---------------- D. Injection ---------------- */
    SS("test-parameter", "-p", NULL, "TESTPARAMETER", INJ, NULL, "Testable parameter(s)"),
    S("skip", NULL, "--skip", "SKIP", INJ, NULL, "Skip testing for given parameter(s)"),
    B("skip-static", NULL, "--skip-static", INJ, "Skip testing parameters that do not appear to be dynamic"),
    S("param-exclude", NULL, "--param-exclude", "REGEX", INJ, NULL, "Regexp to exclude parameters from testing (e.g. \"ses\")"),
    S("param-filter", NULL, "--param-filter", "PLACE", INJ, NULL, "Select testable parameter(s) by place (e.g. \"POST\")"),
    EX("dbms", NULL, "--dbms", "DBMS", INJ, NULL, "MySQL,Oracle,PostgreSQL,Microsoft SQL Server,SQLite,Microsoft Access,IBM DB2,Firebird,Sybase,SAP MaxDB,Informix,MariaDB,HSQLDB,CockroachDB,TiDB,ClickHouse,MonetDB,Presto,Amazon Redshift,Apache Hive", "Force back-end DBMS to provided value", .allow_custom = TRUE),
    SEC("dbms-cred", NULL, "--dbms-cred", "DBMS_CRED", INJ, "DBMS authentication credentials (user:password)"),
    EX("os", NULL, "--os", "OS", INJ, NULL, "Linux,Windows", "Force back-end DBMS operating system to provided value"),
    B("invalid-bignum", NULL, "--invalid-bignum", INJ, "Use big numbers for invalidating values"),
    B("invalid-logical", NULL, "--invalid-logical", INJ, "Use logical operations for invalidating values"),
    B("invalid-string", NULL, "--invalid-string", INJ, "Use random strings for invalidating values"),
    B("no-cast", NULL, "--no-cast", INJ, "Turn off payload casting mechanism"),
    B("no-escape", NULL, "--no-escape", INJ, "Turn off string escaping mechanism"),
    S("prefix", NULL, "--prefix", "PREFIX", INJ, NULL, "Injection payload prefix string"),
    S("suffix", NULL, "--suffix", "SUFFIX", INJ, NULL, "Injection payload suffix string"),
    TX("tamper", NULL, "--tamper", "TAMPER", INJ, "Use given script(s) for tampering injection data", .tooltip = "Comma-separated tamper scripts from the official sqlmap tamper directory. Use Tamper Manager to select and order them."),
    MX("technique", NULL, "--technique", "TECH", INJ, "BEUSTQ", "B,E,U,S,T,Q", "SQL injection techniques to use (default \"BEUSTQ\")"),
    I("time-sec", NULL, "--time-sec", "TIMESEC", INJ, "5", 1, 60, "Seconds to delay the DBMS response (default 5)"),
    B("disable-stats", NULL, "--disable-stats", INJ, "Disable the statistical model for detecting the delay"),
    S("union-cols", NULL, "--union-cols", "UCOLS", INJ, NULL, "Range of columns to test for UNION query SQL injection"),
    S("union-char", NULL, "--union-char", "UCHAR", INJ, NULL, "Character to use for bruteforcing number of columns"),
    S("union-from", NULL, "--union-from", "UFROM", INJ, NULL, "Table to use in FROM part of UNION query SQL injection"),
    S("union-values", NULL, "--union-values", "UVALUES", INJ, NULL, "Column values to use for UNION query SQL injection"),
    SX("dns-domain", NULL, "--dns-domain", "DOMAIN", INJ, NULL, "Domain name used for DNS exfiltration attack", .dangerous = TRUE, .tooltip = "Sends extracted data through DNS queries to the given domain. The domain must also be covered by the authorized allowlist."),
    S("second-url", NULL, "--second-url", "SECOND_URL", INJ, NULL, "Resulting page URL searched for second-order response"),
    F("second-req", NULL, "--second-req", "SECOND_REQ", INJ, "Load second-order HTTP request from file"),

    /* ---------------- E. Detection ---------------- */
    I("level", NULL, "--level", "LEVEL", DET, "1", 1, 5, "Level of tests to perform (1-5, default 1)"),
    I("risk", NULL, "--risk", "RISK", DET, "1", 1, 3, "Risk of tests to perform (1-3, default 1)"),
    S("string", NULL, "--string", "STRING", DET, NULL, "String to match when query is evaluated to True"),
    S("not-string", NULL, "--not-string", "NOT_STRING", DET, NULL, "String to match when query is evaluated to False"),
    S("regexp", NULL, "--regexp", "REGEXP", DET, NULL, "Regexp to match when query is evaluated to True"),
    I("code", NULL, "--code", "CODE", DET, "200", 100, 599, "HTTP code to match when query is evaluated to True"),
    B("smart", NULL, "--smart", DET, "Perform thorough tests only if positive heuristic(s)"),
    B("text-only", NULL, "--text-only", DET, "Compare pages based only on the textual content"),
    B("titles", NULL, "--titles", DET, "Compare pages based only on their titles"),

    /* ---------------- F. Enumeration ---------------- */
    B("all", "-a", "--all", ENUM, "Retrieve everything"),
    B("banner", "-b", "--banner", ENUM, "Retrieve DBMS banner"),
    B("current-user", NULL, "--current-user", ENUM, "Retrieve DBMS current user"),
    B("current-db", NULL, "--current-db", ENUM, "Retrieve DBMS current database"),
    B("hostname", NULL, "--hostname", ENUM, "Retrieve DBMS server hostname"),
    B("is-dba", NULL, "--is-dba", ENUM, "Detect if the DBMS current user is DBA"),
    B("users", NULL, "--users", ENUM, "Enumerate DBMS users"),
    B("passwords", NULL, "--passwords", ENUM, "Enumerate DBMS users password hashes"),
    B("privileges", NULL, "--privileges", ENUM, "Enumerate DBMS users privileges"),
    B("roles", NULL, "--roles", ENUM, "Enumerate DBMS users roles"),
    B("dbs", NULL, "--dbs", ENUM, "Enumerate DBMS databases"),
    B("tables", NULL, "--tables", ENUM, "Enumerate DBMS database tables"),
    B("columns", NULL, "--columns", ENUM, "Enumerate DBMS database table columns"),
    B("schema", NULL, "--schema", ENUM, "Enumerate DBMS schema"),
    B("count", NULL, "--count", ENUM, "Retrieve number of entries for table(s)"),
    B("dump", NULL, "--dump", ENUM, "Dump DBMS database table entries"),
    B("dump-all", NULL, "--dump-all", ENUM, "Dump all DBMS databases tables entries"),
    B("search", NULL, "--search", ENUM, "Search column(s), table(s) and/or database name(s)"),
    B("comments", NULL, "--comments", ENUM, "Check for DBMS comments during enumeration"),
    B("statements", NULL, "--statements", ENUM, "Retrieve SQL statements being run on DBMS"),
    SS("db", "-D", NULL, "DB", ENUM, NULL, "DBMS database to enumerate"),
    SS("tbl", "-T", NULL, "TBL", ENUM, NULL, "DBMS database table(s) to enumerate"),
    SS("col", "-C", NULL, "COL", ENUM, NULL, "DBMS database table column(s) to enumerate"),
    SS("exclude", "-X", NULL, "EXCLUDE", ENUM, NULL, "DBMS database identifier(s) to not enumerate"),
    SS("user", "-U", NULL, "USER", ENUM, NULL, "DBMS user to enumerate"),
    B("exclude-sysdbs", NULL, "--exclude-sysdbs", ENUM, "Exclude DBMS system databases when enumerating tables"),
    S("pivot-column", NULL, "--pivot-column", "PIVOT_COLUMN", ENUM, NULL, "Pivot column name"),
    S("where", NULL, "--where", "DUMPWHERE", ENUM, NULL, "Use WHERE condition while table dumping"),
    I("start", NULL, "--start", "LIMITSTART", ENUM, "1", 0, 100000000, "First dump table entry to retrieve"),
    I("stop", NULL, "--stop", "LIMITSTOP", ENUM, "0", 0, 100000000, "Last dump table entry to retrieve"),
    I("first", NULL, "--first", "FIRSTCHAR", ENUM, "1", 1, 1000000, "First query output word character to retrieve"),
    I("last", NULL, "--last", "LASTCHAR", ENUM, "1", 1, 1000000, "Last query output word character to retrieve"),
    SX("sql-query", NULL, "--sql-query", "SQLQ", ENUM, NULL, "SQL statement to be executed", .dangerous = TRUE, .tooltip = "Executes an arbitrary SQL statement on the back-end DBMS. It can modify or destroy data; Safe Mode blocks it."),
    BX("sql-shell", NULL, "--sql-shell", ENUM, "Prompt for an interactive SQL shell", .dangerous = TRUE, .tooltip = "Interactive SQL shell. The GUI closes stdin, so use --sql-query or --sql-file instead. Requires explicit confirmation."),
    FX("sql-file", NULL, "--sql-file", "SQLFILE", ENUM, "Execute SQL statements from given file(s)", .dangerous = TRUE, .tooltip = "Executes arbitrary SQL statements from a file on the back-end DBMS. Blocked in Safe Mode."),
    B("common-tables", NULL, "--common-tables", ENUM, "Check existence of common tables"),
    B("common-columns", NULL, "--common-columns", ENUM, "Check existence of common columns"),
    B("common-files", NULL, "--common-files", ENUM, "Check existence of common files"),
    B("fingerprint", "-f", "--fingerprint", ENUM, "Perform an extensive DBMS version fingerprint"),

    /* ---------------- G. General ---------------- */
    IS("verbose", "-v", NULL, "VERBOSE", GEN, "1", 0, 6, "Verbosity level: 0-6 (default 1)"),
    FS("sessionfile", "-s", NULL, "SESSIONFILE", GEN, "Load session from a stored (.sqlite) file"),
    FS("trafficfile", "-t", NULL, "TRAFFICFILE", GEN, "Log all HTTP traffic into a textual file"),
    B("abort-on-empty", NULL, "--abort-on-empty", GEN, "Abort data retrieval on empty results"),
    S("answers", NULL, "--answers", "ANSWERS", GEN, NULL, "Set predefined answers (e.g. \"quit=N,follow=N\")"),
    S("base64", NULL, "--base64", "BASE64PARAM", GEN, NULL, "Parameter(s) containing Base64 encoded data"),
    B("base64-safe", NULL, "--base64-safe", GEN, "Use URL and filename safe Base64 alphabet (RFC 4648)"),
    B("batch", NULL, "--batch", GEN, "Never ask for user input, use the default behavior"),
    S("binary-fields", NULL, "--binary-fields", "FIELDS", GEN, NULL, "Result fields having binary values (e.g. \"digest\")"),
    B("check-internet", NULL, "--check-internet", GEN, "Check Internet connection before assessing the target"),
    BX("cleanup", NULL, "--cleanup", GEN, "Clean up the DBMS from sqlmap specific UDF and tables", .dangerous = TRUE, .tooltip = "Removes sqlmap UDFs and temporary tables from the back-end DBMS. Blocked in Safe Mode."),
    S("crawl-exclude", NULL, "--crawl-exclude", "REGEX", GEN, NULL, "Regexp to exclude pages from crawling (e.g. \"logout\")"),
    S("csv-del", NULL, "--csv-del", "CSVDEL", GEN, ",", "Delimiting character used in CSV output (default \",\")"),
    S("charset", NULL, "--charset", "CHARSET", GEN, NULL, "Blind SQL injection charset (e.g. \"0123456789abcdef\")"),
    F("dump-file", NULL, "--dump-file", "DUMPFILE", GEN, "Store dumped data to a custom file"),
    EX("dump-format", NULL, "--dump-format", "FORMAT", GEN, "CSV", "CSV,HTML,SQLITE", "Format of dumped data (CSV (default), HTML or SQLITE)"),
    S("encoding", NULL, "--encoding", "ENCODING", GEN, NULL, "Character encoding used for data retrieval (e.g. GBK)"),
    B("eta", NULL, "--eta", GEN, "Display for each output the estimated time of arrival"),
    B("flush-session", NULL, "--flush-session", GEN, "Flush session files for current target"),
    B("forms", NULL, "--forms", GEN, "Parse and test forms on target URL"),
    B("fresh-queries", NULL, "--fresh-queries", GEN, "Ignore query results stored in session file"),
    I("gpage", NULL, "--gpage", "GOOGLEPAGE", GEN, "1", 1, 1000, "Use Google dork results from specified page number"),
    F("har", NULL, "--har", "HARFILE", GEN, "Log all HTTP traffic into a HAR file"),
    B("hex", NULL, "--hex", GEN, "Use hex conversion during data retrieval"),
    D("output-dir", NULL, "--output-dir", "OUTPUTDIR", GEN, "Custom output directory path"),
    B("parse-errors", NULL, "--parse-errors", GEN, "Parse and display DBMS error messages from responses"),
    FX("preprocess", NULL, "--preprocess", "PREPROCESS", GEN, "Use given script(s) for preprocessing (request)", .dangerous = TRUE, .tooltip = "Runs a local Python script on every request before it is sent. Blocked in Safe Mode."),
    FX("postprocess", NULL, "--postprocess", "POSTPROCESS", GEN, "Use given script(s) for postprocessing (response)", .dangerous = TRUE, .tooltip = "Runs a local Python script on every response. Blocked in Safe Mode."),
    B("repair", NULL, "--repair", GEN, "Redump entries having unknown character marker (?)"),
    F("save", NULL, "--save", "SAVECONFIG", GEN, "Save options to a configuration INI file"),
    S("scope", NULL, "--scope", "SCOPE", GEN, NULL, "Regexp for filtering targets"),
    B("skip-heuristics", NULL, "--skip-heuristics", GEN, "Skip heuristic detection of vulnerabilities"),
    B("skip-waf", NULL, "--skip-waf", GEN, "Skip heuristic detection of WAF/IPS protection"),
    S("table-prefix", NULL, "--table-prefix", "TABLE_PREFIX", GEN, "sqlmap", "Prefix used for temporary tables (default: \"sqlmap\")"),
    S("test-filter", NULL, "--test-filter", "FILTER", GEN, NULL, "Select tests by payloads and/or titles (e.g. ROW)"),
    S("test-skip", NULL, "--test-skip", "SKIP", GEN, NULL, "Skip tests by payloads and/or titles (e.g. BENCHMARK)"),
    S("time-limit", NULL, "--time-limit", "TIME", GEN, NULL, "Run with a time limit in seconds (e.g. 3600)"),
    B("unsafe-naming", NULL, "--unsafe-naming", GEN, "Disable escaping of DBMS identifiers (e.g. \"user\")"),
    S("web-root", NULL, "--web-root", "WEBROOT", GEN, NULL, "Web server document root directory (e.g. \"/var/www\")"),
    B("debug", NULL, "--debug", GEN, "Display extra debugging information (hidden sqlmap option)"),

    /* ---------------- H. Miscellaneous ---------------- */
    SS("mnemonics", "-z", NULL, "MNEMONICS", MISC, NULL, "Use short mnemonics (e.g. \"flu,bat,ban,tec=EU\")"),
    SX("alert", NULL, "--alert", "ALERT", MISC, NULL, "Run host OS command(s) when SQL injection is found", .dangerous = TRUE, .tooltip = "Executes a local operating-system command when an injection is found. Blocked in Safe Mode."),
    B("beep", NULL, "--beep", MISC, "Beep on question and/or when vulnerability is found"),
    B("dependencies", NULL, "--dependencies", MISC, "Check for missing (optional) sqlmap dependencies"),
    B("disable-coloring", NULL, "--disable-coloring", MISC, "Disable console output coloring"),
    B("disable-hashing", NULL, "--disable-hashing", MISC, "Disable hash analysis on table dumps"),
    B("list-tampers", NULL, "--list-tampers", MISC, "Display list of available tamper scripts"),
    B("no-logging", NULL, "--no-logging", MISC, "Disable logging to a file"),
    B("no-truncate", NULL, "--no-truncate", MISC, "Disable console output truncation"),
    B("offline", NULL, "--offline", MISC, "Work in offline mode (only use session data)"),
    BX("purge", NULL, "--purge", MISC, "Safely remove all content from sqlmap data directory", .dangerous = TRUE, .tooltip = "Deletes sqlmap's local data directory content. Blocked in Safe Mode."),
    F("results-file", NULL, "--results-file", "RESULTS", MISC, "Location of CSV results file in multiple targets mode"),
    BX("shell", NULL, "--shell", MISC, "Prompt for an interactive sqlmap shell", .tooltip = "Interactive sqlmap shell. The GUI closes stdin; this option is not useful in a non-interactive scan."),
    D("tmp-dir", NULL, "--tmp-dir", "TMPDIR", MISC, "Local directory for storing temporary files"),
    B("unstable", NULL, "--unstable", MISC, "Adjust options for unstable connections"),
    B("update", NULL, "--update", MISC, "Update sqlmap to the latest development version"),
    B("wizard", NULL, "--wizard", MISC, "Simple wizard interface for beginner users"),

    /* ---------------- I. File and OS features ---------------- */
    BX("udf-inject", NULL, "--udf-inject", FOS, "Inject custom user-defined functions", .dangerous = TRUE, .tooltip = "Creates and injects custom UDFs into the back-end DBMS. Blocked in Safe Mode."),
    FX("shared-lib", NULL, "--shared-lib", "SHLIB", FOS, "Local path of the shared library", .dangerous = TRUE, .requires = "udf-inject"),
    SX("file-read", NULL, "--file-read", "FILENAME", FOS, NULL, "Read a file from the back-end DBMS file system", .dangerous = TRUE, .tooltip = "Reads arbitrary files from the back-end server. Blocked in Safe Mode."),
    FX("file-write", NULL, "--file-write", "LOCALFILE", FOS, "Write a local file on the back-end DBMS file system", .dangerous = TRUE, .requires = "file-dest", .tooltip = "Uploads a local file to the back-end server. Blocked in Safe Mode."),
    SX("file-dest", NULL, "--file-dest", "DESTFILE", FOS, NULL, "Back-end DBMS absolute filepath to write to", .dangerous = TRUE, .requires = "file-write"),
    SX("os-cmd", NULL, "--os-cmd", "OSCMD", FOS, NULL, "Execute an operating system command", .dangerous = TRUE, .tooltip = "Executes commands on the back-end operating system. Blocked in Safe Mode."),
    BX("os-shell", NULL, "--os-shell", FOS, "Prompt for an interactive operating system shell", .dangerous = TRUE),
    BX("os-pwn", NULL, "--os-pwn", FOS, "Prompt for an OOB shell, Meterpreter or VNC", .dangerous = TRUE),
    BX("os-smbrelay", NULL, "--os-smbrelay", FOS, "One click prompt for an OOB shell, Meterpreter or VNC", .dangerous = TRUE),
    BX("os-bof", NULL, "--os-bof", FOS, "Stored procedure buffer overflow exploitation", .dangerous = TRUE),
    BX("priv-esc", NULL, "--priv-esc", FOS, "Database process user privilege escalation", .dangerous = TRUE),
    D("msf-path", NULL, "--msf-path", "MSFPATH", FOS, "Local path where Metasploit Framework is installed"),
    S("tmp-path", NULL, "--tmp-path", "TMPPATH", FOS, NULL, "Remote absolute path of temporary files directory"),
    B("reg-read", NULL, "--reg-read", FOS, "Read a Windows registry key value"),
    BX("reg-add", NULL, "--reg-add", FOS, "Write a Windows registry key value data", .dangerous = TRUE),
    BX("reg-del", NULL, "--reg-del", FOS, "Delete a Windows registry key value", .dangerous = TRUE),
    S("reg-key", NULL, "--reg-key", "REGKEY", FOS, NULL, "Windows registry key"),
    S("reg-value", NULL, "--reg-value", "REGVAL", FOS, NULL, "Windows registry key value"),
    S("reg-data", NULL, "--reg-data", "REGDATA", FOS, NULL, "Windows registry key value data"),
    S("reg-type", NULL, "--reg-type", "REGTYPE", FOS, NULL, "Windows registry key value type"),
};

#undef TGT
#undef REQ
#undef OPT
#undef INJ
#undef DET
#undef ENUM
#undef GEN
#undef MISC
#undef FOS
#undef B
#undef BX
#undef S
#undef SX
#undef SS
#undef I
#undef IX
#undef IS
#undef E
#undef EX
#undef M
#undef MX
#undef F
#undef FX
#undef FS
#undef D
#undef T
#undef TX
#undef SEC

static const char *category_names[] = {
    "Target", "Request", "Optimization", "Injection", "Detection",
    "Enumeration", "General", "Miscellaneous", "File & OS"
};

static const char *category_keys[] = {
    "target", "request", "optimization", "injection", "detection",
    "enumeration", "general", "misc", "file-os"
};

const FlagDef *flag_registry(gsize *count) {
    if (count) *count = G_N_ELEMENTS(registry);
    return registry;
}

const FlagDef *flag_find_by_id(const char *id) {
    if (!id) return NULL;
    for (gsize i = 0; i < G_N_ELEMENTS(registry); i++) {
        if (g_strcmp0(registry[i].id, id) == 0) return &registry[i];
    }
    return NULL;
}

const FlagDef *flag_find_by_opt(const char *opt) {
    if (!opt) return NULL;
    for (gsize i = 0; i < G_N_ELEMENTS(registry); i++) {
        const FlagDef *d = &registry[i];
        if ((d->short_opt && g_strcmp0(d->short_opt, opt) == 0) ||
            (d->long_opt && g_strcmp0(d->long_opt, opt) == 0) ||
            g_strcmp0(d->id, opt) == 0) {
            return d;
        }
    }
    return NULL;
}

const char *flag_category_name(FlagCategory category) {
    if (category < 0 || category >= FLAG_CAT_COUNT) return "Unknown";
    return category_names[category];
}

const char *flag_category_key(FlagCategory category) {
    if (category < 0 || category >= FLAG_CAT_COUNT) return "unknown";
    return category_keys[category];
}

const char *flag_type_name(FlagType type) {
    switch (type) {
        case FLAG_BOOL: return "boolean";
        case FLAG_INT: return "integer";
        case FLAG_STRING: return "string";
        case FLAG_ENUM: return "enum";
        case FLAG_MULTI_ENUM: return "multi-enum";
        case FLAG_MULTI_TEXT: return "multi-text";
        case FLAG_FILE: return "file";
        case FLAG_DIR: return "directory";
        case FLAG_SECRET: return "secret";
    }
    return "string";
}

const char *flag_primary_opt(const FlagDef *def) {
    if (!def) return "";
    if (def->prefer_short && def->short_opt) return def->short_opt;
    if (def->long_opt) return def->long_opt;
    if (def->short_opt) return def->short_opt;
    return "";
}

static FlagValue *flag_value_new(const FlagDef *def) {
    FlagValue *v = g_new0(FlagValue, 1);
    v->def = def;
    v->enabled = FALSE;
    v->value = g_strdup(def->default_value ? def->default_value : "");
    return v;
}

static void flag_value_free(FlagValue *v) {
    if (!v) return;
    g_free(v->value);
    g_free(v);
}

FlagStore *flag_store_new(void) {
    FlagStore *store = g_new0(FlagStore, 1);
    store->values = g_ptr_array_new_with_free_func((GDestroyNotify)flag_value_free);
    for (gsize i = 0; i < G_N_ELEMENTS(registry); i++) {
        g_ptr_array_add(store->values, flag_value_new(&registry[i]));
    }
    flag_store_reset_defaults(store);
    return store;
}

void flag_store_free(FlagStore *store) {
    if (!store) return;
    if (store->values) g_ptr_array_free(store->values, TRUE);
    g_free(store);
}

FlagValue *flag_value_get(FlagStore *store, const char *id) {
    if (!store || !id) return NULL;
    for (guint i = 0; i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        if (g_strcmp0(v->def->id, id) == 0) return v;
    }
    return NULL;
}

gboolean flag_is_enabled(const FlagStore *store, const char *id) {
    FlagValue *v = flag_value_get((FlagStore *)store, id);
    return v && v->enabled;
}

const char *flag_get_value(const FlagStore *store, const char *id) {
    FlagValue *v = flag_value_get((FlagStore *)store, id);
    if (!v) return NULL;
    if (v->value) return v->value;
    return v->def->default_value ? v->def->default_value : "";
}

gboolean flag_set_bool(FlagStore *store, const char *id, gboolean enabled) {
    FlagValue *v = flag_value_get(store, id);
    if (!v || !v->def->is_bool) return FALSE;
    v->enabled = enabled ? TRUE : FALSE;
    g_free(v->value);
    v->value = g_strdup(enabled ? "1" : "");
    return TRUE;
}

gboolean flag_set_value(FlagStore *store, const char *id, const char *value) {
    FlagValue *v = flag_value_get(store, id);
    if (!v || v->def->is_bool) return FALSE;
    g_free(v->value);
    v->value = g_strdup(value ? value : "");
    v->enabled = TRUE;
    return TRUE;
}

gboolean flag_disable(FlagStore *store, const char *id) {
    FlagValue *v = flag_value_get(store, id);
    if (!v) return FALSE;
    v->enabled = FALSE;
    return TRUE;
}

void flag_store_clear_all(FlagStore *store) {
    if (!store) return;
    for (guint i = 0; i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        v->enabled = FALSE;
        g_free(v->value);
        v->value = g_strdup(v->def->default_value ? v->def->default_value : "");
    }
}

void flag_store_reset_defaults(FlagStore *store) {
    if (!store) return;
    flag_store_clear_all(store);
    /* Conservative, low-impact defaults; Safe Mode enforces these limits. */
    static const char *enabled_defaults[] = {
        "batch", "level", "risk", "threads", "timeout", "retries", "technique"
    };
    for (gsize i = 0; i < G_N_ELEMENTS(enabled_defaults); i++) {
        FlagValue *v = flag_value_get(store, enabled_defaults[i]);
        if (v) v->enabled = TRUE;
    }
}

JsonNode *flag_store_to_json(const FlagStore *store) {
    JsonBuilder *b = json_builder_new();
    json_builder_begin_object(b);
    for (guint i = 0; store && i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        json_builder_set_member_name(b, v->def->id);
        json_builder_begin_object(b);
        json_builder_set_member_name(b, "enabled");
        json_builder_add_boolean_value(b, v->enabled);
        json_builder_set_member_name(b, "value");
        json_builder_add_string_value(b, v->value ? v->value : "");
        json_builder_end_object(b);
    }
    json_builder_end_object(b);
    JsonNode *root = json_builder_get_root(b);
    g_object_unref(b);
    return root;
}

gboolean flag_store_from_json(FlagStore *store, JsonNode *node, GError **error) {
    if (!store || !node) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Missing flag configuration");
        return FALSE;
    }
    JsonNode *root_node = node;
    if (JSON_NODE_HOLDS_OBJECT(root_node)) {
        JsonObject *root = json_node_get_object(root_node);
        if (json_object_has_member(root, "flags") && json_object_get_member(root, "flags") &&
            JSON_NODE_HOLDS_OBJECT(json_object_get_member(root, "flags"))) {
            root_node = json_object_get_member(root, "flags");
        }
    }
    if (!JSON_NODE_HOLDS_OBJECT(root_node)) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Flag configuration must be a JSON object");
        return FALSE;
    }
    store->loading = TRUE;
    flag_store_clear_all(store);
    JsonObject *obj = json_node_get_object(root_node);
    GList *members = json_object_get_members(obj);
    for (GList *l = members; l; l = l->next) {
        const char *id = l->data;
        FlagValue *v = flag_value_get(store, id);
        if (!v) continue; /* forward compatibility: unknown options are ignored */
        JsonNode *mnode = json_object_get_member(obj, id);
        if (!mnode) continue;
        if (JSON_NODE_HOLDS_OBJECT(mnode)) {
            JsonObject *mo = json_node_get_object(mnode);
            if (json_object_has_member(mo, "enabled")) {
                JsonNode *en = json_object_get_member(mo, "enabled");
                if (JSON_NODE_HOLDS_VALUE(en) && json_node_get_value_type(en) == G_TYPE_BOOLEAN) {
                    v->enabled = json_node_get_boolean(en);
                }
            }
            if (json_object_has_member(mo, "value")) {
                JsonNode *vn = json_object_get_member(mo, "value");
                if (JSON_NODE_HOLDS_VALUE(vn) && json_node_get_value_type(vn) == G_TYPE_STRING) {
                    g_free(v->value);
                    v->value = g_strdup(json_node_get_string(vn));
                } else if (JSON_NODE_HOLDS_VALUE(vn) && json_node_get_value_type(vn) == G_TYPE_INT64) {
                    g_free(v->value);
                    v->value = g_strdup_printf("%" G_GINT64_FORMAT, json_node_get_int(vn));
                }
            }
        } else if (JSON_NODE_HOLDS_VALUE(mnode)) {
            GType t = json_node_get_value_type(mnode);
            if (t == G_TYPE_BOOLEAN) {
                v->enabled = json_node_get_boolean(mnode);
            } else if (t == G_TYPE_STRING) {
                const char *s = json_node_get_string(mnode);
                v->enabled = s && *s;
                g_free(v->value);
                v->value = g_strdup(s ? s : "");
            }
        }
    }
    g_list_free(members);
    store->loading = FALSE;
    return TRUE;
}

char *flag_store_serialize(const FlagStore *store) {
    JsonNode *root = flag_store_to_json(store);
    JsonGenerator *gen = json_generator_new();
    json_generator_set_pretty(gen, TRUE);
    json_generator_set_root(gen, root);
    char *data = json_generator_to_data(gen, NULL);
    g_object_unref(gen);
    json_node_free(root);
    return data;
}

gboolean flag_store_deserialize(FlagStore *store, const char *json, GError **error) {
    if (!json) {
        g_set_error(error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT, "Empty JSON");
        return FALSE;
    }
    JsonParser *parser = json_parser_new();
    gboolean ok = FALSE;
    if (!json_parser_load_from_data(parser, json, -1, error)) {
        g_object_unref(parser);
        return FALSE;
    }
    JsonNode *root = json_parser_get_root(parser);
    if (root) ok = flag_store_from_json(store, root, error);
    g_object_unref(parser);
    return ok;
}

GPtrArray *flag_store_dangerous_enabled(const FlagStore *store) {
    GPtrArray *out = g_ptr_array_new();
    for (guint i = 0; store && i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        if (v->enabled && v->def->dangerous) g_ptr_array_add(out, (gpointer)v->def);
    }
    return out;
}

GPtrArray *flag_store_snapshot_enabled(const FlagStore *store) {
    GPtrArray *out = g_ptr_array_new();
    for (guint i = 0; store && i < store->values->len; i++) {
        FlagValue *v = g_ptr_array_index(store->values, i);
        if (v->enabled) g_ptr_array_add(out, (gpointer)v->def);
    }
    return out;
}
