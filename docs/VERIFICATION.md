# Verification record

Date: 2026-12-26
Environment: Parrot Security 7.5 (Linux x86_64), GCC 14.2.0, GTK 3.24.49, GLib/GIO 2.84.4,
libcurl 8.14.1, json-glib 1.10.6, libxml2 2.9.14, sqlmap 1.10.4#stable, CMake 4.5.1.

## Build

```sh
bash scripts/build.sh
```

- Configure and Release build completed successfully.
- No compiler warnings in project sources.
- `build/sqlhelm` and `build/tests/test_core` link successfully.

## Automated tests

```sh
bash scripts/run-tests.sh
```

Result: **14 / 14 test groups pass** (`ctest`: `100% tests passed`, ~0.35 s).

Covered areas:

1. `/encoding/url` — percent decoding, plus handling, invalid escapes, standard/alphanumeric/base64/hex detection, nested decoding.
2. `/encoding/html` — named entities (case-sensitive), decimal/hex numeric entities, malformed entities.
3. `/url/parse-query` — URL components, IPv6, duplicates, empty/flag parameters, nested decoding, Base64, relative reference resolution, URL validation.
4. `/scope/guard` — allowlist, wildcard semantics, explicit removal, copy, scheme/special-IP blocking.
5. `/request/parse-extract` — raw HTTP request parsing/rebuilding, headers, form/JSON body parameter extraction, selection preview, secret masking helpers.
6. `/html/forms` — form/field extraction, inputs, disabled/submit/hidden fields, select/textarea, action resolution.
7. `/flags/registry-serialization` — registry integrity, defaults, serialization, forward compatibility, dangerous-option detection, reset.
8. `/command/builder` — argv construction, masking, technique validation, Safe Mode limits, missing values, conflicts, Scope Guard errors, secondary URLs, Google dork blocking, quoting helpers.
9. `/config/projects-import-export` — settings/project/preset persistence, project export/import round-trip, malformed import rejection, `0600` file permissions.
10. `/results/parser` — confirmed summary findings, potential-only findings, failures/warnings/info, DBMS/enumeration/dump/evidence, risk levels, remediation text, empty output.
11. `/results/store` — scan record save/load/delete, output log loading, stale-running recovery, JSON round-trip, ordering.
12. `/reports/generate` — HTML/TXT/JSON/CSV generation, escaping, masking, option toggles, empty-scan handling.
13. `/process/manager` — local `/bin/sh` execution, live stdout/stderr, exit code, duration, SIGTERM cancellation, spawn failure.
14. `/http/local-integration` — local mock HTTP server on `127.0.0.1`, scoped fetch, response/request headers, redirects within scope, out-of-scope redirect blocking, HTTP 500 handling, non-allowlisted host blocking.

No test contacted a public site.

## GUI / screenshot smoke test

All 12 pages were rendered offscreen to PNG via:

```sh
timeout 25 env DISPLAY=:1 GDK_BACKEND=x11 ./build/sqlhelm \
  --data-dir /tmp/opencode/sqlhelm-data-test --page <page> \
  --screenshot docs/screenshots/<page>.png
```

Pages verified: `dashboard`, `targets`, `analyzer`, `forms`, `parameters`, `scan-config`,
`tamper`, `execution`, `results`, `reports`, `history`, `settings`.

Screenshots are committed under `docs/screenshots/` at 1360×860 (tamper: 1379×860).

Window title verified while running under X11 (`xwininfo -root -tree`): `SQLHelm` (role `sqlhelm`, GTK application ID `org.sqlhelm.app`).

## CLI smoke test

- `./build/sqlhelm --version` prints version.
- `./build/sqlhelm --help` prints usage and options.
- `cmake --install build --prefix /tmp/opencode/sqlhelm-install` installs
  `bin/sqlhelm` and `share/sqlhelm/resources/styles.css`; the installed binary
  launched from outside the repository loads the stylesheet without warnings.

## Notes / limitations

- The Windows code paths are implemented with `G_OS_WIN32` guards but were not exercised in this Linux environment.
- Live `sqlmap` execution is wired through `GSubprocess`, tested via the process-manager integration tests with local commands; automated tests avoid running `sqlmap` against public hosts.
