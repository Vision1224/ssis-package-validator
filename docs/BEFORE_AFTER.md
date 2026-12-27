# Before and after

This page is the portfolio argument: what changes for a team that adopts the
validator, expressed as the failure it prevents.

## The failure mode this replaces

A connection manager is renamed during a refactor. Visual Studio renames the
references it can see. One task held its connection in a property expression
written as a string, and one precedence constraint pointed at a task that was
renamed by hand in the XML. The package still opens. It still deploys. It fails
at 02:00 with:

```text
Error: The connection "CM_Staging_Legacy" is not found. This error is thrown by
Connections collection enumerator on the ConnectionManager object.
```

The debugging path is: open the package in the designer, click through forty
tasks, find the one that points at a name that no longer exists, and wonder why
the build said nothing.

## Before

```text
$ git commit -m "refactor: rename staging connection"
$ # CI: green. Deploy: green. Runtime: 02:00, page the on-call engineer.
```

Nothing in the toolchain reads the XML. The compiler sees a `.dtsx` as an opaque
artifact. Review sees a 4 000-line diff of Base64-ish noise.

## After

```text
$ ssis-validate packages/

FAIL packages/Load_Orders.dtsx  (Load_Orders)  [1 error]
  ERROR   SSV106  Reference to a missing connection manager
          task 'Load Staging Rows' references connection manager 'CM_Staging_Legacy'
          which is not declared
          at Load_Orders\Load Staging Rows
          evidence: reference=CM_Staging_Legacy
          fix: Create the missing connection manager, or repoint the task at an existing one.

FAILED: 1 error(s), 0 warning(s), 0 info(s) — exit 1
```

The pull request stops. The message names the task, the missing manager, and the
fix. The reviewer does not need to understand SSIS internals to see that the
rename was incomplete.

## Concrete diffs this catches

| Change in the diff | Rule | What the reviewer sees |
|--------------------|------|------------------------|
| Connection manager renamed, one task not updated | `SSV106` | Task and missing name |
| Two tasks duplicated by copy/paste | `SSV301`, `SSV302` | Shared DTSID, shared name |
| Variable defined but no longer used | `SSV204` | Variable name and scope |
| Precedence constraint to a deleted task | `SSV202` | Both endpoints |
| `@[User::BatchId]` typo in an expression | `SSV201` | The expression owner and the name |
| Password pasted into a connection string | `SSV601` | Masked evidence plus property |
| Configuration rows pointing at a variable that was renamed | `SSV401` | Configuration entry and target |
| Protection level switched to `EncryptSensitiveWithPassword` without a password | `SSV404` | Protection level |
| Task disabled and forgotten | `SSV502` | Task path |

## What stays the same

* No new service, no database access, no credentials in CI.
* The package files are never modified; the tool is read-only by construction.
* The gate is opt-in per rule family, so legacy packages can adopt it gradually.

## Cost

```text
14 packages, 60 findings: ~0.2 s on a laptop, ~1 s including interpreter start-up.
```

The committed `evidence/` directory is the reproducible proof: same corpus, same
rules, same counts.
