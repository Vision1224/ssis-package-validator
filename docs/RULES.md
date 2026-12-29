# Rule reference

Every finding carries a stable identifier of the form `SSV<number>`. The
numbering is grouped by concern and is never reused, so a suppression written
into a pipeline today keeps its meaning when new rules appear.

| Range   | Concern                                                        |
|---------|----------------------------------------------------------------|
| `SSV0xx` | File level: XML safety, package structure, version metadata    |
| `SSV1xx` | Connection managers: duplicates, incomplete, unused, dangling  |
| `SSV2xx` | References: variables, parameters, precedence, reachability    |
| `SSV3xx` | Duplicate identifiers: executables, variables, constraints     |
| `SSV4xx` | Configuration entries and package protection level             |
| `SSV5xx` | Maintainability and operational readiness warnings (advisory)  |
| `SSV6xx` | Secret exposure and authentication hygiene                     |

Severity drives the exit code. `error` findings fail the run by default;
`warning` and `info` findings do not, unless you ask for them with
`--fail-on warning` or `--fail-on info`.

* `error` - the package will fail at run time, or is unsafe to ship.
* `warning` - the package will cost somebody time, or is fragile.
* `info` - look once; it may be intentional.


## File and package structure

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV001` | error | **Package file is not well-formed XML.** The file cannot be parsed as XML, so no static analysis is possible. Truncated check-ins and merge conflicts are the usual causes. | Re-save the package from the designer or restore it from source control. |
| `SSV004` | error | **File is not an SSIS package.** The XML root element is not a DTS:Executable, so the file is not a package (it may be a project file, a .params file, or another XML document). | Point the validator at the .dtsx packages inside the SSIS project. |
| `SSV005` | error | **Package executable type is missing or not Microsoft.Package.** The root DTS:Executable must declare ExecutableType='Microsoft.Package'. A different value usually means the file is a task fragment or a project file rather than a deployable package. | Open the file in Visual Studio/BIDS and save it as an SSIS package, or validate the correct file from the SSIS project. |
| `SSV006` | error | **Package has no ObjectName.** An unnamed package cannot be referenced reliably by parent packages, SQL Agent steps, catalogs, or package configurations. | Set the package Name property before deployment. |
| `SSV007` | warning | **Package contains no tasks.** A package with no executable tasks does nothing at runtime and is usually the result of an interrupted save or a template placeholder. | Add the intended control flow tasks or remove the unused package. |
| `SSV008` | info | **Unrecognised task type.** The executable type is not part of the catalog of built-in SSIS tasks and containers. Third-party components are expected here; the informational note helps reviewers confirm the dependency exists on the target server. | Confirm the referenced custom task or third-party component is installed on every server that will run the package. |
| `SSV009` | warning | **Package version metadata is missing or malformed.** PackageFormatVersion/VersionMajor/VersionMinor are numeric properties. Missing or non-numeric values break deployment scripts that compare versions and may indicate a hand-edited package. | Let the designer populate the version properties and increment VersionBuild on release. |

## Connection managers

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV101` | error | **Duplicate connection manager name.** Two connection managers with the same name in the same scope make name-based references ambiguous: SSIS binds the first match, so a task can silently use the wrong server. | Rename one connection manager or remove the redundant definition. |
| `SSV102` | error | **Duplicate connection manager identifier.** Connection managers are referenced by DTSID in some encodings. Two managers sharing an identifier make id-based references resolve to whichever object the runtime sees first. | Regenerate the DTSID of the duplicate (designer: delete and recreate the manager). |
| `SSV103` | error | **Connection manager definition is incomplete.** Every connection manager needs an ObjectName (for references and configuration paths) and a CreationName (the provider/moniker the runtime must instantiate). | Complete the name and provider properties in the connection manager editor. |
| `SSV104` | error | **Connection manager has no connection string.** A provider-based connection manager without a connection string cannot open a connection at runtime. If the value is supplied by an expression or configuration, the expression/configuration is the source of truth and this finding should be reviewed, not blindly fixed. | Provide the connection string, or add a ConnectionString property expression that resolves it at runtime. |
| `SSV105` | warning | **Connection manager is never used.** An unreferenced connection manager is dead configuration: it still appears in the deployment, still needs credentials, and often hides a renamed or deleted task. | Remove the unused connection manager or wire it into the task that needs it. |
| `SSV106` | error | **Reference to a missing connection manager.** A task points at a connection manager that does not exist in its scope. SSIS fails validation (or the task at runtime) with 'the connection manager is not found'. | Create the missing connection manager, or repoint the task at an existing one. |
| `SSV107` | warning | **Connection managers share an identical connection string.** Duplicate connection strings usually mean copy-pasted connection managers. They drift apart over time, so one environment update silently misses half the tasks. Evidence is redacted. | Keep a single connection manager and reference it from every task. |
| `SSV108` | warning | **Connection manager identifier is missing or malformed.** Connection managers are expected to carry a unique GUID DTSID. A missing or malformed value breaks id-based references and tooling that tracks objects across versions. | Recreate the connection manager in the designer so it receives a new DTSID. |

## Reference integrity

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV201` | error | **Expression references an undefined variable or parameter.** Expressions are validated at package validation time. A reference to a variable, package parameter, or system variable that does not exist fails validation and, in production, aborts the package. | Create the referenced variable/parameter, correct the spelling, or delete the stale expression. |
| `SSV202` | error | **Precedence constraint points at a missing executable.** A precedence constraint links two executables. If either endpoint no longer resolves to a task in the package, the control flow cannot be rebuilt after deployment and the package fails validation. | Recreate the precedence constraint between existing tasks. |
| `SSV203` | error | **Expression-based precedence constraint has no expression.** When a precedence constraint uses expression evaluation (Expression, ExpressionAndConstraint, or ExpressionOrConstraint), the expression is mandatory. SSDT omits the Value attribute for the default Success constraint, so an absent Value alone is not a defect. | Add the expression in the precedence constraint editor or switch back to a constraint value. |
| `SSV204` | warning | **Variable is declared but never used.** Variables that no expression, configuration, or property references are dead weight. They also mislead maintainers into thinking the value is consumed somewhere. | Remove the unused variable or wire it into the task that should read it. |
| `SSV205` | warning | **Top-level task is not connected to the control flow.** A top-level task with no incoming or outgoing precedence constraint runs unconditionally in parallel with the rest of the flow. That is sometimes intentional, but far more often it is a leftover from a refactor. | Connect the task with precedence constraints or remove it. |
| `SSV206` | error | **Precedence constraint links a task to itself.** A self-referencing precedence constraint can never be satisfied: the task cannot start before it completes. | Delete the self-referencing constraint and reconnect the intended tasks. |
| `SSV207` | error | **Precedence constraints form a cycle.** Control flow must be acyclic. A cycle makes the package impossible to schedule: each task waits for another task in the loop. | Break the cycle by removing the constraint that closes the loop. |
| `SSV208` | info | **Project parameter reference cannot be verified from the package.** Project-level parameters are stored in the .ispac project, not in the .dtsx. The validator therefore cannot prove the parameter exists; the note keeps the reference visible during review. | Confirm the project parameter exists in the SSIS project (or its .params file) before deployment. |

## Duplicate identifiers

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV301` | error | **Duplicate executable identifier.** Executables are identified by a GUID DTSID. Duplicates are created by copy-pasting XML by hand and break event handlers, logs, and id-based references, which then bind to the wrong task. | Regenerate the DTSID for the duplicated executable in the designer. |
| `SSV302` | error | **Duplicate task name in the same container.** Sibling executables must have unique names. SSIS builds logical paths from the name chain, so duplicates make package configurations, logs, and parent-package variables resolve to the wrong object. | Rename one of the tasks so every sibling name is unique. |
| `SSV303` | error | **Duplicate variable in the same scope.** Variable names are unique per (scope, namespace). A duplicate makes `@[User::Name]` resolve to whichever definition the engine picked, which is a classic silent-wrong-result bug. | Delete or rename the duplicate variable. |
| `SSV304` | error | **Duplicate precedence constraint identifier.** Precedence constraints carry a DTSID used for annotations and logging. Duplicate identifiers inside one container make those references ambiguous. | Delete and recreate the duplicated precedence constraint. |
| `SSV305` | error | **Task has no executable identifier.** Every executable must carry a DTSID. Without one, event handlers, logging, and id-based references cannot address the task. | Recreate the task in the designer so it receives a DTSID. |
| `SSV306` | warning | **Sibling task names differ only by letter case.** SSIS comparisons are frequently case-insensitive (configuration filters, parent-package variables, log names). Sibling names that differ only by case resolve unpredictably across operators. | Rename one task so the names differ by more than letter case. |

## Configuration and protection

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV401` | error | **Package configuration targets a missing object.** A configuration entry writes to a variable, connection, or executable that does not exist. At runtime the configuration silently does nothing (or the package fails validation), which is a classic 'why is my value not applied' incident. | Repoint the configuration at an existing object or recreate the referenced object. |
| `SSV402` | error | **Package configuration targets an unknown property.** The configuration path names a property that the target object does not expose. The value is never applied, and the mistake is invisible until the deployed package behaves differently from the designer. | Correct the property name in the configuration entry. |
| `SSV403` | warning | **Package configuration entry is empty.** Source-backed entries (file, environment variable, registry, INI file, SQL Server table, including the indirect variants) need a non-empty source location. SSDT stores the individual property paths in the external source, not in the .dtsx, so an absent PropertyPath alone is not a defect. | Fill in the configuration source, or remove the entry. |
| `SSV404` | error | **Protection level requires a password that is not set.** EncryptSensitiveWithPassword and EncryptAllWithPassword packages need a package password. Without it the package cannot be saved/opened consistently and deployment fails. | Set the package password, or switch to a protection level that matches the deployment process. |
| `SSV405` | warning | **Protection level is tied to the current user profile.** EncryptSensitiveWithUserKey and EncryptAllWithUserKey encrypt with the current Windows profile. The package cannot be decrypted by the SQL Agent service account or by another developer, which is one of the most common deployment incidents. | Use EncryptSensitiveWithPassword or a project-level protection level that fits automated deployment. |
| `SSV406` | error | **Package protection level is invalid.** ProtectionLevel must be an integer 0-5. An unrecognised value causes the runtime to reject the package or fall back to an unintended encryption mode. | Set ProtectionLevel to a documented value (0-5). |
| `SSV407` | warning | **Configuration filter is required but missing.** SQL Server table configurations (type 7, and type 9 for an indirect connection) select rows by ConfigurationFilter. Without a filter, every package sharing the table receives the same values. | Set the package ConfigurationFilter to a unique value. |
| `SSV408` | warning | **Connection strings contain secrets that will not be saved.** With ProtectionLevel=0 (DontSaveSensitive) SSIS strips sensitive values when the package is saved. Connection strings that carry passwords will be empty at runtime unless a configuration supplies them. | Supply credentials from a configuration, or use a protection level that persists them securely. |
| `SSV409` | warning | **Unknown package configuration type.** ConfigurationType must be a documented DTSConfigurationType value (0-10). Unknown values are ignored by the runtime, so the configuration has no effect. | Set ConfigurationType to a documented value: 0 parent variable, 1 file, 2 environment variable, 3 registry, 4/5/6 indirect, 7 SQL Server table, 8 INI file, 9/10 indirect. |
| `SSV410` | info | **Package configuration property path format is not supported.** The property path is not one of the shapes the validator understands (package property, variable, connection manager, or executable). The entry is reported but not resolved, so a broken target cannot be excluded from review. | Use the standard \Package.<Object>[<name>].Properties[<property>] form. |
| `SSV604` | error | **Configuration writes a secret into a plaintext source.** File, environment variable, registry, and INI configurations store values in plaintext, including the indirect variants that read the location from an environment variable. Writing a password or other secret through them exposes the credential to everyone who can read the source. | Store credentials in a secret manager or an encrypted SQL configuration table. |

## Secrets and authentication

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV002` | error | **Unsafe XML construct rejected.** The file contains a DOCTYPE, an entity declaration, or an external entity reference. These constructs enable XXE and entity-expansion attacks and never appear in legitimate SSIS packages, so the validator refuses to process the file. | Do not open the file in any tool until its provenance is confirmed; regenerate the package from a trusted source. |
| `SSV003` | error | **Package exceeds XML safety limits.** The file is larger, deeper, or more element-heavy than the configured ceilings. Oversized input is treated as hostile to keep validation deterministic and bounded. | Confirm the file is a real package; raise the limits deliberately if it is legitimate. |
| `SSV601` | error | **Connection string contains a plaintext secret.** A password or token is stored in clear text inside the package. Anyone who can read the .dtsx, its source control history, or a build artifact can read the credential. The finding never repeats the value. | Remove the credential from the connection string and supply it through a secure configuration (SQL configuration table with encryption, or a secret store) at runtime. |
| `SSV602` | error | **Secret-valued property is not marked sensitive.** SSIS encrypts properties marked Sensitive=1 according to the package protection level. A password-like property without that marker is saved verbatim even when the package claims to encrypt sensitive data. | Mark the property sensitive in the designer, or move the value to a secure configuration. |
| `SSV603` | warning | **SQL command embeds a credential literal.** Command text that contains a password literal ends up in package logs, profiler traces, and query plans. The finding reports the redacted statement only. | Use integrated authentication, a parameterized command, or a secret store lookup. |
| `SSV605` | info | **Connection string uses SQL authentication.** SQL authentication sends a user id and password with the connection. It is legitimate, but integrated authentication is preferred and every credential must come from a secure source. Evidence is redacted. | Prefer Integrated Security=SSPI where possible; otherwise supply the credential from a secure configuration. |

## Maintainability

| Rule | Severity | Detects | Remediation |
|------|----------|---------|-------------|
| `SSV501` | warning | **Task has no description.** The description is what SSIS shows in logs and in the package explorer. Undescribed tasks make incident triage slower and hide intent from reviewers. | Add a one-line description that states what the task does and why. |
| `SSV502` | warning | **Task is disabled.** A disabled task is skipped at runtime. Disabled tasks left in production packages hide removed functionality and confuse impact analysis. | Re-enable the task or delete it after confirming nothing depends on it. |
| `SSV503` | warning | **Package logging is not enabled.** Without logging the package produces no durable record of task outcome, row counts, or errors. Operations cannot investigate a failed nightly load after the fact. | Enable SSIS logging with at least OnError and OnTaskFailed events. |
| `SSV504` | warning | **Task has no failure path.** A task with no outgoing Failure/Completion constraint and FailPackageOnFailure not set lets the package continue after a failure, which can commit partial results. | Add an error-handling constraint or set FailPackageOnFailure=True. |
| `SSV505` | warning | **Data Flow task has no components.** A Data Flow task without sources, transformations, or destinations validates but moves no data. It is usually a placeholder left behind during development. | Add the intended source/destination components or remove the empty Data Flow. |
| `SSV506` | info | **Package has no description.** The package description is surfaced by the SSIS catalog and by SQL Agent. It is the cheapest form of operational documentation. | Add a package description describing its purpose and schedule. |
| `SSV507` | warning | **Package defines no event handlers.** Packages with tasks but no event handlers cannot centralise error handling, auditing, or notification. Each task has to carry its own duplicated recovery logic. | Add an OnError handler (or OnTaskFailed) that logs and notifies. |

## Suppressing a rule

Suppression is a property of the run, not of the file: a `.dtsx` has no comment
channel that a validator can trust, so the tool never rewrites packages.

```bash
ssis-validate packages/ --ignore SSV507        # switch off one rule
ssis-validate packages/ --ignore 'SSV5*'       # switch off a family
ssis-validate packages/ --select SSV1*,SSV6*   # run only connection and secret rules
```

The report records what actually ran in `rules_applied`, so a reviewer can see
which checks produced the verdict.
