# Changelog

## 1.0.1 (not yet released)

A patch number, but it is more than bug fixes: it adds SARIF output, a GitHub Action and a
pre-commit hook, and some runs that passed with 1.0.0 now fail (see below).

- The text report shows control characters from file names and package content as escapes,
  so they can no longer add lines such as a fake `PASSED` or clear the terminal.
- A `--select` or `--ignore` that leaves no rule to run is a usage error (exit 2). Before,
  `--select ,` or `--ignore '*'` checked nothing and reported PASSED.
- A directory scan now finds `.DTSX` in any letter case and packages in hidden
  folders, and reads a folder name such as `proj[1]` literally. A folder or package
  that cannot be read, or a folder with no package files, is an error instead of being
  skipped. A link that points to nothing is passed over unless its name ends in `.dtsx`.
  A link chain too deep or circular to follow is an error.
  Folder loops end. The pre-commit hook matches any letter case too.
- CI fails if coverage drops below 94% (Python 3.9 measures 94%, newer versions 95%).
- Packaging: PyPI metadata (SPDX license expression, project links, absolute README links)
  and a manually run publish workflow. Building from source now needs setuptools 77.0.3 or newer.
- `--format sarif`, a GitHub Action and a pre-commit hook.
- `--select` no longer drops the finding for a file that cannot be parsed, so a
  broken package fails the run instead of passing it.
- Text report: a file that did not parse is never shown as `OK`.

## 1.0.0 — 2026-12-28

First release.

- Static checks for SSIS `.dtsx` packages: 53 rules covering structure, connections,
  references, duplicates, configuration, maintainability and secrets.
- Text and JSON reports, with a published JSON Schema.
- Hardened XML reading: DTD and entity declarations are refused, sizes are bounded.
- No runtime dependencies. Python 3.9 to 3.13.

### Fixed since 1.0.0-rc1

- Read connection strings, Execute SQL tasks, Data Flow connections and configuration
  types in the shape SSDT saves them.
- Refuse to write the report over an input package.
- An unwritable `--output` now reports a one-line error (exit 2) instead of a traceback.
- A package file name that is not valid UTF-8 no longer crashes `--output` and empties
  the report file. Printing such a name no longer crashes either.
- Reports no longer repeat a password inside ODBC braces (`Pwd={a;b}`), in a
  `scheme://user:password@host` address or in an `Authorization:` header.
