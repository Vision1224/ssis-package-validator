# Security model

The validator reads untrusted XML from repositories and build artifacts. That is
the threat model: a hostile or corrupted `.dtsx` must not be able to read local
files, make network requests, exhaust memory, or cause the tool to print secrets
into a log that is wider than the file's audience.

## XML hardening

`src/ssis_validator/safe_xml.py` refuses to hand a dangerous document to the
standard library at all:

| Attack | Control | Reason code |
|--------|---------|-------------|
| XXE: `<!ENTITY x SYSTEM "file:///etc/passwd">` | Any `<!DOCTYPE>` is rejected before parsing | `doctype_forbidden` |
| SSRF: external entity pointing at `http://…` | Same guard: no DTD, no entity | `doctype_forbidden` |
| Entity expansion ("billion laughs") | Same guard, plus text-length cap | `doctype_forbidden` / `text_too_large` |
| Parameter entities | Same guard | `doctype_forbidden` |
| Huge files | `--max-bytes` (default 20 MiB) checked before parse | `input_too_large` |
| Deep nesting | `--max-depth` (default 256) enforced during the build | `nesting_too_deep` |
| Element flooding | `--max-elements` (default 500 000) | `too_many_elements` |
| Text flooding | `--max-text-chars` (default 64 MiB of characters) | `text_too_large` |

Because there is no DTD handling path in the code, there is nothing to
misconfigure: `xml.etree` only ever sees documents that contain no `DOCTYPE`.
`tests/test_safe_xml.py` asserts each row above, including a test that a local
file entity cannot be materialised.

## No execution, no connections, no decryption

The tool never:

* executes a package or an SSIS expression,
* imports a database driver or opens a socket,
* decrypts `EncryptedPackage` blobs or `PackagePassword` values,
* modifies, moves, or rewrites the files it reads,
* shells out to `dtutil`, `dtexec`, or any other binary.

`EncryptSensitiveWithPassword` is reported *by configuration state* (`SSV404`):
the presence of the protection level and of a package password property. The
blob is never inspected, so a false sense of "the password works" is impossible.

## Secret handling

Findings are meant to be pasted into pull requests, tickets, and CI logs, so
secret material is masked before it reaches a `Finding`:

* connection-string values whose key is a credential (`Password`, `Pwd`,
  `AccessKey`, `Token`, `SAS`, `ClientSecret`, …) become `***`,
* SQL evidence strips `--` and `/* … */` comments, masks every quoted literal,
  and masks credential assignments (`PASSWORD=…`, `OLD_PASSWORD=…`, `pwd=…`,
  `SECRET=…`) and credential procedures (`sp_addlogin`, `sp_password`,
  `sp_addlinkedsrvlogin`, `sp_setapprole`, `ALTER LOGIN`, …). It also flags
  `xp_cmdshell` command text that passes a password flag to `sqlcmd`, `bcp`, or
  `osql`.
* secret property values are never echoed; only the property *name* is,
* names, paths, and expressions interpolated into findings pass through the
  same text redaction,
* evidence strings are truncated after masking.

Detection is pattern based and covers only the forms listed above. Obfuscated,
dynamically assembled, or less common credential syntax can be missed.

`tests/test_rules_security.py` and `tests/test_samples.py` assert that the fake
passwords committed in `samples/` never appear anywhere in a text or JSON
report.

What is *not* masked, because it is not a secret: server names, database names,
user ids, and provider names. Those are needed to act on a finding.

The redaction layer is a safety net against accidental disclosure, not a
compliance boundary. Do not commit real connection strings to a corpus.

## Dependency policy

Runtime dependencies: none. The package imports only the standard library
(`argparse`, `json`, `re`, `xml.etree.ElementTree`, `dataclasses`, `typing`).
This removes the usual supply-chain surface for a tool that build agents run
with repository write access. Development dependencies (`pytest`, `jsonschema`,
`ruff`) are not installed in production.

## Least privilege in CI

The suggested workflow uses `contents: read` and uploads the JSON report as an
artifact. The tool needs no token, no database credential, and no network
access; if a pipeline grants it more than that, the pipeline is over-provisioned.

## Reporting a vulnerability

Open a private security advisory on the repository, or email the maintainer
listed in `pyproject.toml`. Please include the minimal `.dtsx` (with fake
credentials) and the command line used. Do not attach production packages.
