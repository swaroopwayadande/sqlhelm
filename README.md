# SQLHelm

**A native GTK3 desktop workbench for the official [`sqlmap`](https://sqlmap.org/) CLI — written in pure C11 for authorized security testing.**

SQLHelm does not reimplement SQL injection testing. It wraps the real `sqlmap` you already have installed: you build and inspect the exact argument vector, confirm authorization, run the scan asynchronously without a shell, watch stdout/stderr live, and parse findings only from what `sqlmap` actually prints or writes. Reports can be exported as HTML, plain text, JSON, or CSV.

SQLHelm is an independent project and is not affiliated with or endorsed by the sqlmap project.

## Highlights

- **Pure C11 + GTK3** — no Electron, Python, Qt, web view, or runtime service. Uses GLib/GIO, libcurl, libxml2, and json-glib.
- **Complete command builder** — a data-driven registry of over 200 official `sqlmap` options with search, category filters, tooltips, validation, conflicts, dependencies, presets, and a live masked command preview.
- **Safe by default** — explicit authorization confirmation for every scan, Safe Mode enabled by default, dangerous-option warnings and second confirmation, and an opt-in host allowlist called **Scope Guard**.
- **Async, shell-free execution** — `sqlmap` runs via `GSubprocess` with an argv array, live stdout/stderr capture, elapsed time, exit status, and safe stop/cancel. The GTK main thread is never blocked.
- **Truthful results** — findings are parsed only from real `sqlmap` output and artifacts, with confirmed and potential findings kept distinct. SQLHelm never invents findings.
- **Local-only by design** — no telemetry, no hidden scans, no background network activity. Data stays on your machine with `0600` file permissions on POSIX.
- **Reports that travel** — HTML, TXT, JSON, and CSV reports with a preview, optional raw output, evidence, remediation guidance, configuration snapshot, and secret masking.

## Screenshots

![SQLHelm dashboard](docs/screenshots/dashboard.png)

<table>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/targets.png"><img src="docs/screenshots/targets.png" width="430" alt="Target Manager"></a><br>
<b>Target Manager</b>
</td>
<td width="50%" align="center">
<a href="docs/screenshots/analyzer.png"><img src="docs/screenshots/analyzer.png" width="430" alt="URL and Request Analyzer"></a><br>
<b>URL &amp; Request Analyzer</b>
</td>
</tr>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/forms.png"><img src="docs/screenshots/forms.png" width="430" alt="HTML Form Discovery"></a><br>
<b>HTML Form Discovery</b>
</td>
<td width="50%" align="center">
<a href="docs/screenshots/parameters.png"><img src="docs/screenshots/parameters.png" width="430" alt="Parameter Discovery"></a><br>
<b>Parameter Discovery</b>
</td>
</tr>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/scan-config.png"><img src="docs/screenshots/scan-config.png" width="430" alt="Scan Configuration"></a><br>
<b>Scan Configuration</b>
</td>
<td width="50%" align="center">
<a href="docs/screenshots/tamper.png"><img src="docs/screenshots/tamper.png" width="430" alt="Tamper Manager"></a><br>
<b>Tamper Manager</b>
</td>
</tr>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/execution.png"><img src="docs/screenshots/execution.png" width="430" alt="Scan Execution"></a><br>
<b>Scan Execution</b>
</td>
<td width="50%" align="center">
<a href="docs/screenshots/results.png"><img src="docs/screenshots/results.png" width="430" alt="Results Explorer"></a><br>
<b>Results Explorer</b>
</td>
</tr>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/reports.png"><img src="docs/screenshots/reports.png" width="430" alt="Reports"></a><br>
<b>Reports</b>
</td>
<td width="50%" align="center">
<a href="docs/screenshots/history.png"><img src="docs/screenshots/history.png" width="430" alt="History and Projects"></a><br>
<b>History &amp; Projects</b>
</td>
</tr>
<tr>
<td width="50%" align="center">
<a href="docs/screenshots/settings.png"><img src="docs/screenshots/settings.png" width="430" alt="Settings"></a><br>
<b>Settings</b>
</td>
<td width="50%"></td>
</tr>
</table>

## The 12 pages

| Page | Purpose |
| --- | --- |
| **Dashboard** | Project summary, quick actions, live counts (targets, scans, confirmed/potential findings), sqlmap environment, and safety status. |
| **Target Manager** | Manage projects and authorized targets (URL, method, POST data, headers, cookies, scope statement). Adding a target requires an authorization acknowledgement and adds its host to Scope Guard. |
| **URL & Request Analyzer** | Parse URLs and query parameters, decode values (single, nested, HTML entity, Base64), inspect and normalize raw HTTP requests, diff requests, fetch pages within scope, and use the 11-operation Encoding Toolkit. |
| **HTML Form Discovery** | Fetch an authorized page through Scope Guard, extract forms and fields with libxml2, choose eligible fields, and send them to Parameter Discovery or Scan Configuration. |
| **Parameter Discovery** | Collect GET/POST/Cookie/Header/URI parameters from URLs, forms, and raw requests; mask sensitive values; choose which parameters sqlmap should test via `-p`. |
| **Scan Configuration** | Render the complete central sqlmap flag registry with search, category and enabled-only filters, adaptive controls, validation, warnings, dangerous-option callouts, presets, and a live masked command preview. |
| **Tamper Manager** | Browse tamper scripts discovered in the installed sqlmap `tamper/` directory, inspect descriptions and DBMS hints, and build an ordered `--tamper` chain. |
| **Scan Execution** | Confirm authorization (plus an extra confirmation for dangerous options), run sqlmap asynchronously, stream stdout/stderr, track elapsed time and exit status, stop/cancel, clear the view, and export logs. |
| **Results Explorer** | Inspect only facts parsed from real sqlmap output: confirmed vs. potential findings, informational lines, failed checks, databases/tables/columns, evidence, DBMS metadata, risk rating, and raw output. |
| **Reports** | Generate and preview HTML, TXT, JSON, and CSV reports with selectable configuration snapshot, evidence, remediation guidance, and raw output. |
| **History & Projects** | Browse scan history with status, timing, exit code, findings, and risk; reopen results/reports; manage projects; import/export JSON projects. |
| **Settings** | Detect the sqlmap executable, version, Python interpreter, and tamper directory; configure Safe Mode, decode depth, desktop notifications, Scope Guard allowlist, optional manual GitHub release check, and data directory. |

## Safety model

SQLHelm is built for engagements where you have **explicit written permission** to test. The application adds guardrails around sqlmap, but they assist rather than replace your authorization and judgment.

- **Authorized scans only** — every scan requires an authorization confirmation dialog. Projects and targets record scope/authorization statements, and target creation requires an explicit authorization checkbox.
- **Safe Mode (default on)** — blocks dangerous options (OS shell, file read/write, UDF, registry, privilege escalation, `--sql-query`/`--sql-file`/`--sql-shell`, `--eval`, `--alert`, `--preprocess`/`--postprocess`, DNS exfiltration domains, `--purge`, `--cleanup`, and more), caps `--level` at 2, `--risk` at 1, `--threads` at 2, and `--crawl` at 2, and requires `--batch`.
- **Dangerous options stay visible, not silent** — when Safe Mode is disabled, dangerous options show explicit callouts, require an extra confirmation, and are highlighted in the command preview.
- **Scope Guard allowlist** — exact hosts, IPs, or `*.domain` wildcards (wildcards match subdomains only, not the apex). Non-http(s) schemes, link-local/multicast/unspecified addresses, Google dork mode (`-g`), unapproved redirects, secondary URLs (`--second-url`, `--csrf-url`, `--safe-url`), request/target files, and `-d` connection strings are validated. DNS resolution and redirects are checked hop-by-hop (manual redirect handling, max 5).
- **No shell execution** — the command preview uses platform-appropriate quoting for display only. Scans execute the argv array directly through `GSubprocess`; stdin is `/dev/null` (POSIX) or `NUL` (Windows). Stop sends `SIGTERM` first and force-terminates after 3 seconds if needed.
- **Secret masking** — values for `--cookie`, `--auth-cred`, `--proxy-cred`, `--dbms-cred`, `--data`, sensitive `--header`/`--headers` lines, and similar options are masked in command previews, display commands, saved-scan display strings, and reports. Raw argv is stored locally in `scan.json` only so a scan can be reproduced.
- **Local-only behavior** — no telemetry, analytics, hidden scans, or background network requests. Outbound requests happen only when you trigger a scoped page fetch, a scan, or the optional **Check Latest Release on GitHub** button.
- **Private local storage** — JSON state, scan records, and captured logs are written atomically with `0600` permissions on POSIX. Exported projects and reports contain the data you choose to export; protect them accordingly.

## Requirements

- **OS:** Linux (tested) or Windows (see [Platform notes](#platform-notes))
- **Compiler:** C11 compiler (GCC 11+ or Clang 14+; MSVC 2019+ on Windows)
- **Build:** CMake 3.16+, pkg-config on Linux
- **Libraries:** GTK 3.24+, GLib/GIO 2.66+, libcurl 7.80+, json-glib 1.6+, libxml2 2.9+ with HTML parser
- **Runtime tool:** official `sqlmap` installed (`sqlmap` on `PATH`, or configure its location in **Settings**)
- **Optional for tests:** `/bin/sh` and `/bin/sleep` on POSIX

Verified development environment: Parrot Security 7.5 (Linux x86_64), GCC 14.2.0, GTK 3.24.49, GLib/GIO 2.84.4, libcurl 8.14.1, json-glib 1.10.6, libxml2 2.9.14, sqlmap 1.10.4#stable, CMake 4.5.1. See [`docs/VERIFICATION.md`](docs/VERIFICATION.md).

### Debian / Ubuntu packages

```sh
sudo apt install build-essential cmake pkg-config \
  libgtk-3-dev libcurl4-openssl-dev libjson-glib-dev libxml2-dev \
  sqlmap
```

## Build

```sh
git clone https://github.com/swaroopwayadande/sqlhelm.git
cd sqlhelm
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Or use the helper script:

```sh
bash scripts/build.sh
```

`scripts/env.sh` is sourced by `build.sh` and `run-tests.sh`. It is a no-op when development packages are installed system-wide. If you keep a local development sysroot outside the system (for example in a non-root build environment), point `SQLHELM_SYSROOT` at it or place it at `~/.local/sqlhelm-sysroot`; the helper adds its pkg-config directories automatically.

### Install

```sh
cmake --install build --prefix "$HOME/.local"
```

This installs:

- `$HOME/.local/bin/sqlhelm`
- `$HOME/.local/share/sqlhelm/resources/styles.css`

Make sure `$HOME/.local/bin` is on your `PATH`.

## Run

```sh
./build/sqlhelm
# or, after installing:
sqlhelm
```

SQLHelm looks for `sqlmap` on `PATH` and inspects `/usr/share/sqlmap` (Linux) for tamper scripts. Use **Settings** to point at a specific executable or `sqlmap.py`.

### Command-line options

| Option | Description |
| --- | --- |
| `--data-dir <dir>` | Override the data directory (default `~/.local/share/sqlhelm`, or `$SQLHELM_DATA_DIR`) |
| `--page <name>` | Open a page on startup: `dashboard`, `targets`, `analyzer`, `forms`, `parameters`, `scan-config`, `tamper`, `execution`, `results`, `reports`, `history`, `settings` |
| `--screenshot <file.png>` | Render the window to PNG and exit (used for documentation/UI smoke tests) |
| `--help`, `--version` | Show usage or version |

### Typical workflow

1. **Settings** — verify sqlmap detection and leave Safe Mode enabled.
2. **History & Projects** or **Target Manager** — create a project, add the engagement scope/authorization statement, and add a target URL. Adding a target requires ticking the authorization checkbox; its host enters the Scope Guard allowlist.
3. **URL & Request Analyzer** — optionally inspect URL parameters and decoded values, or paste a raw HTTP request (for example from Burp) and extract parameters.
4. **HTML Form Discovery** — optionally fetch an authorized page, inspect forms, and send fields to Parameter Discovery or Scan Configuration.
5. **Parameter Discovery** — select the parameters sqlmap should test and apply them to `-p`.
6. **Scan Configuration** — choose a target, search and adjust options, attach tampers, review validation/warnings, and check the masked command preview. Save and reload presets as needed.
7. **Start Scan** — confirm authorization (and dangerous options, if any). The scan runs asynchronously with live output and Stop support.
8. **Results Explorer** / **Reports** — inspect confirmed vs. potential findings, enumeration, evidence, and raw output; export HTML, TXT, JSON, or CSV reports.
9. **History & Projects** — reopen past scans, export/import projects, and manage saved history.

## Local data layout

```
~/.local/share/sqlhelm/
├── settings.json        # sqlmap path, Safe Mode, decode depth, notifications, Scope Guard allowlist
├── projects.json        # projects, targets, saved parameters, current project
├── presets.json         # named flag snapshots
└── scans/
    └── <scan-id>/
        ├── scan.json    # metadata, argv, masked display command, config snapshot, parsed result
        ├── output.log   # combined stdout + stderr captured from sqlmap
        └── stderr.log   # stderr only
```

JSON files are written atomically (`g_file_set_contents`) and set to mode `0600` on POSIX. Captured scan logs are also written with mode `0600`.

Projects exported via **Export Project** contain project metadata, the scope statement, and target definitions, including any POST data, headers, or cookies you entered. Exports are written with mode `0600`; protect them accordingly. Scan records store the raw argv locally for reproducibility, while UI display strings, previews, and report output mask secret values. If you consider target URLs or request bodies sensitive, protect the data directory.

## Results parsing and truthfulness

SQLHelm never invents findings. [`src/core/results_parser.c`](src/core/results_parser.c) parses only what sqlmap actually printed or wrote:

- **Confirmed findings** come from sqlmap's final `sqlmap identified the following injection point(s)...` summary blocks (parameter, location, type, title, payload).
- **Potential findings** are shown only when sqlmap reported a parameter as injectable during testing and no final summary block was captured (for example, a scan cancelled early). They are labelled `POTENTIAL` and explained.
- **Informational lines**, **failed checks** (errors, warnings such as "does not seem to be injectable", critical messages), DBMS metadata, database names, tables, columns, dumped rows, and raw output are taken verbatim from sqlmap output (ANSI control codes stripped) or artifacts under the configured output directory.

If sqlmap confirms nothing, the UI says so explicitly and notes that absence of a finding is not proof of safety.

## Tests

```sh
bash scripts/run-tests.sh
```

Or directly:

```sh
source scripts/env.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The test suite (`tests/test_core.c`) uses GLib's test framework and covers 14 groups:

- URL decoding and parsing: percent decoding, nested/Base64 values, invalid escapes, IPv6, relative references
- HTML entity decoding: named entities, decimal/hex numeric entities, malformed entities, case sensitivity
- Query extraction: duplicates, empty values, flags without `=`, nested decoding
- Scope Guard: allowlist, wildcards, removal, copy, scheme and special-IP blocking
- Raw HTTP request parsing/rebuilding, header editing, parameter extraction, selection preview, secret masking helpers
- HTML form extraction: inputs, hidden/checkbox/select/textarea/disabled/submit fields, action resolution
- Flag registry integrity, defaults, serialization/deserialization, forward compatibility, dangerous-option detection
- Command builder: argv construction, quoting, masking, technique validation, Safe Mode limits, missing values, conflicts, scope errors, secondary URLs, Google dork blocking
- Config/project/preset persistence, project export/import round-trip, malformed import rejection, `0600` permissions
- Results parsing: confirmed summary, potential-only, failures/warnings/info, DBMS/enumeration/dump/evidence, risk levels, remediation text, empty output
- Scan record save/load/delete, stale-running recovery, log loading, JSON round-trip, permissions
- Reports: HTML/TXT/JSON/CSV generation, escaping, masking, option toggles, empty-scan handling
- Process manager: local `/bin/sh` streaming, exit code, duration, SIGTERM cancellation, spawn failure
- HTTP client against a **local mock server** on `127.0.0.1`: scoped fetch, headers, forms, redirects, out-of-scope blocking, HTTP errors, non-allowlisted host blocking

No test ever contacts a public site.

## Architecture

```
include/sqlhelm.h          Umbrella header with all public types and prototypes
src/
├── main.c                 Entry point (locale setup, sqlhelm_application_run)
├── application.c          AppState, event bus, projects/targets/scans, chrome refresh, CLI
├── core/
│   ├── url_parser.c       URL decomposition, query parsing, nested decoding, host normalization
│   ├── request_parser.c   Raw HTTP request parser/rebuilder, parameter extraction, preview
│   ├── scope_manager.c    Scope Guard allowlist, URL validation, DNS checks
│   ├── html_parser.c      libxml2 HTML form/field extraction, action resolution
│   ├── http_client.c      libcurl GET with manual redirect loop, truncation, GitHub release check
│   ├── sqlmap_flags.c     Central flag registry (217 options), defaults, JSON (de)serialization
│   ├── command_builder.c  Validation, Scope Guard flag checks, argv construction, masking/quoting
│   ├── config_manager.c   Settings/projects/presets load/save, project import/export, permissions
│   ├── sqlmap_engine.c    sqlmap discovery, version/Python/tamper directory detection
│   ├── process_manager.c  Async GSubprocess execution, pipes, stdout/stderr threads, cancel
│   ├── results_parser.c   Parser for real sqlmap output; risk and remediation helpers
│   ├── results_store.c    Scan records and parsed results as JSON, output logs, history
│   └── report_generator.c HTML/TXT/JSON/CSV report generation with masking
├── ui/
│   ├── widgets.c          Shared widgets, CSS helpers, badges, syntax highlighting, dialogs
│   ├── main_window.c      Window shell, sidebar, topbar, stack, status bar, CSS loading, shortcuts
│   ├── dashboard_page.c
│   ├── target_manager_page.c
│   ├── request_analyzer_page.c
│   ├── encoding_toolkit.c
│   ├── diff_dialog.c
│   ├── form_discovery_page.c
│   ├── parameter_discovery_page.c
│   ├── scan_config_page.c
│   ├── tamper_manager_page.c
│   ├── execution_view_page.c
│   ├── results_view_page.c
│   ├── reports_page.c
│   ├── history_page.c
│   └── settings_page.c
└── utils/
    ├── encoding.c         URL/HTML/Base64/hex/nested decoding
    ├── file_utils.c       Atomic writes, directories, timestamps, durations, resource lookup
    ├── logger.c           Timestamped stderr logging, ANSI stripping
    └── validators.c       Hostname/URL/number validation, sensitive-name detection, masking
resources/styles.css       Dark cybersecurity theme (installed to share/sqlhelm/resources/)
scripts/                   env.sh, build.sh, run-tests.sh
tests/                     test_core.c, fixtures/, CMakeLists.txt
docs/                      screenshots/, VERIFICATION.md
```

### Extending option coverage

Edit the `registry[]` table in [`src/core/sqlmap_flags.c`](src/core/sqlmap_flags.c) and rebuild. Each entry declares an id, short/long option, value name, category, type, default, allowed values, tooltip, and behavior flags such as `dangerous`, `requires`, `conflicts`, `repeatable`, and `allow_custom`. The Scan Configuration page, presets, flag serialization, command builder, and safety checks pick it up automatically. Unknown options in imported JSON are ignored for forward compatibility.

### Keyboard shortcuts

- `Ctrl+1` … `Ctrl+9` — jump to pages 1–9
- `Ctrl+0` — Reports
- `Ctrl+,` — Settings
- `Ctrl+Q` — quit (prompts if a scan is running and cancels it first)

## Platform notes

- The code is pure C11 with GLib/GIO/GTK3/libcurl/json-glib/libxml2. CMake links `ws2_32` on Windows and sets `WIN32_EXECUTABLE`.
- Process execution uses `GSubprocess` argv arrays on both platforms; stdin is `/dev/null` on POSIX and `NUL` on Windows. On Windows, cancellation uses `g_subprocess_force_exit` (see `process_manager.c`).
- Shell quoting for command preview (`command_quote_display`) includes a Windows branch using double-quote/backslash rules. It is for display only and is never executed by a shell.
- Paths use GLib APIs (`g_build_filename`, `g_get_user_data_dir`, `g_get_home_dir`) and `G_OS_WIN32` guards. The sqlmap launcher may be `sqlmap`, `sqlmap.py`, or `python sqlmap.py`; detection probes for a Python interpreter and builds `launch_prefix` accordingly.
- Permissions (`0600`) are applied on POSIX; Windows relies on user-profile ACLs for the data directory.
- The primary development and test environment is Linux. Windows code paths are compiled conditionally and have not been exercised in this environment; MSYS2/MinGW or MSVC + vcpkg GTK3 may be used to produce a Windows build.

## Troubleshooting

- **"sqlmap was not found"** — install sqlmap or set its path/script in **Settings** and click **Detect**.
- **Stylesheet warning** — run `sqlhelm` from the repository/build layout, install it with `cmake --install`, or point `SQLHELM_RESOURCES` at the directory containing `styles.css`.
- **Blank `--screenshot` output on Wayland** — run with `GDK_BACKEND=x11` so the X11/XWayland backend is used.
- **Build cannot find GTK/curl/json-glib/libxml2 without root** — see the `SQLHELM_SYSROOT` note under [Build](#build).
- **Data location** — override with `--data-dir <dir>` or `SQLHELM_DATA_DIR`.

## Security and legal notice

Use SQLHelm only against systems you own or have explicit written permission to test. `sqlmap` performs intrusive tests that can modify or overload a target. SQLHelm blocks dangerous options by default, requires authorization acknowledgements, and enforces a host allowlist, but these safeguards are aids — they do not replace your own authorization and judgment. The authors accept no liability for misuse or damage.

## License

GNU General Public License v3.0 — see [`LICENSE`](LICENSE).
