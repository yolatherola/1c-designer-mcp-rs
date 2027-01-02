# 1C Designer MCP for Windows x64

The [two-client training workflow](components/designer-mcp-rs/README.md#получение-новой-формы-во-вторую-учебную-базу) supports `get_report_version` for a report and its new managed form. The server verifies both client bindings, version 3 and the five saved files. The root and templates are excluded from the update.

[Русский](README.md) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [MIT](LICENSE)

Run `cargo test --release --locked schedul` in the component directory for offline scheduler checks. The [live scheduled job example](components/designer-mcp-rs/README.md#как-проверить-регламентное-задание) requires a dedicated 8.3.18.1208 x86 FileDB. Two independent Rust processes read the counter around one thin client session.

A local [Model Context Protocol](https://modelcontextprotocol.io/) server written in Rust for developers working with 1C:Enterprise. It speaks JSON-RPC over standard input and output.

For version 3 of a closed training FileDB and its repository, combine `history.staging` and `savedParent`. Check `repositoryCheck` in the responses to `reconcile_saved_report` and `capture_requirements`. The server compares the registration, report and module with the prior verified commit and checks the capture owner. Carry the original snapshot into the commit profile. Each write requires its own permission.

Before adding the first managed form to an existing report, use `--report-placement` with an optional [savedParent snapshot](components/designer-mcp-rs/README.md#сверка-регистрации-перед-добавлением-первой-формы-отчёта). Pin Configuration.xml, the report descriptor and its original object module in a separate directory. The plan checks registration, name, UUID and original contents. Call `reconcile_saved_report` to recheck the same snapshot. Only the report needs capture. No live access or write permission is implied.

To discover offline preparation support for existing modules, managed forms and XML templates, start a separate copy of the server with `--require-runtime-sha256 <trusted-sha256>` first. Call `runtime_identity` and `prepared_capabilities` with `{}`. Compare `preparedCapabilitiesSha256` with `registrySha256`. The catalogue describes eleven compiled package families. Use `tools/list` for the current profile. Discovery requires no 1C installation and grants no permissions.

For one existing managed report form in a fresh two-user training repository, the `managedReportForm` profile checks the free parent and the exact form revision. Capture, save and commit each need separate confirmation. The second version must contain only the form, with both stored resources matching the saved configuration. The optional `actions.receive` section binds the second user and the SHA-256 of the entire original form resource. With a matching commit receipt and separate permission, `get_repository_module` receives only that form without updating the database. This requires an isolated 8.3.18 fixture. To test the rules offline, run `cargo test --release --locked --bin designer-mcp repository::actions::form::` in the component directory.

For layout or module edits from one sealed plan, configure `actions.managedReportForm.reviewedPlan` and `actions.receive` on a fresh pair. Supply `planFingerprint` on capture, save, commit and get, along with separate permissions. Each action verifies the pinned snapshots and package. A matching module alone cannot authorize a different form resource. The existing profile without a plan stays module-only.

After a layout-only commit, `--committed-module` can read identical BSL in both versions of the first training client. The server requires a reviewed layout change and verifies distinct full form resources against the original and committed revisions. This also covers symbol search and context in the observed module.

After commit and before database update, start separate `--saved-modules` sessions with `--committed-module` on the closed first client. `database_saved` reads revision 1 and `main_saved` reads revision 2. Symbol and context queries recheck observed sources. The training pair is required for these reads. The public tests use synthetic inputs.

For 1–32 existing managed forms, set `mode` to `plan` in the managed forms profile and add a `planName`. Call `plan_change` with that name, the pinned Git revision as `gitBase`, and exactly the changed relative layout and module paths as `changedPaths`. Pass the returned operation ID as `planOperationId`, the plan fingerprint and the pinned saved directory as `baselineRoot` to `prepare_forms_from_plan`. The server verifies both local snapshots and writes three files per form. No Git scan, 1C session or deployment is involved. Review mode checks existing results without repairing them.

The separate `rust-module-deployment-v4` profile can apply existing module changes to a dedicated synthetic FileDB without a repository. It requires both save and ordinary database update permissions and explicit confirmations at dispatch. The server stages unchanged managed form dependencies and verifies the exact Russian comparison report. Use `mixed_package_status` after a lost response. Never retry an uncertain write. Run `cargo test --release --locked --bin designer-mcp deployment::` in the component for offline tests. Platform acceptance needs an isolated 1C installation.

Use `rust-managed-form-deployment-v1` on a fresh synthetic 8.3.18.1208 x86 FileDB to apply a single reviewed plan for existing managed forms. Pin both files for each form and provide one package reference to `prepare_existing_module_deployment`. Save and database update each require permission. The server verifies the exact XML and BSL and compares the complete form resources in both configurations after update. The offline tests above run without a platform. End-to-end verification requires a dedicated fixture.

The `rust-module-preflight-v3` installation mode checks existing module packages against a scoped saved configuration read on a dedicated artificial FileDB. It supports the 13 fixture module variants. Only changed bodies enter the local payload. Parent references use the fixture baseline unless selected separately. This mode cannot apply a change. Run `cargo test --release --locked --bin designer-mcp extended_preflight` in the component for the offline tests.

Use `--resource-modules <profile.json> --sha256 <profile-sha256>` for existing ordinary forms and web services. Call `prepare_resource_module_change` or `prepare_resource_module_batch` for up to 32 modules. Only XML 2.11 and a specific two-stream Form.bin layout are supported. Verify the body files with `--review-resource-modules`. A clean clone can run synthetic tests. Checking live platform compatibility requires an independent test database.

Use `--managed-forms <profile.json> --sha256 <profile-sha256>` with two pinned local snapshots to prepare an existing managed form or a batch of up to 32. The tools `prepare_form_change` and `prepare_form_batch_change` include only the descriptor, form XML and module for each member. Parents are checked separately. Switch to `--review-managed-forms` for read-only verification. Neither mode accesses 1C or confirms a live baseline.

## Explore BSL context and XML templates offline

For a fresh subscription fixture, grant version 3 requires `initialCounter=0`. The control write must leave the counter at zero and the trigger must raise it to one. Version 2 receipts remain readable with their original grant and worker digest.

Run `cargo test --release --locked event` in the [server directory](components/designer-mcp-rs/) to test the event subscription policy offline. The live `apply_and_test_event_subscription` check compares two test writes and reads the counter in separate processes on a dedicated 8.3.18.1208 x86 training database.

Run `cargo test --release --locked role` in the component directory to check the [role restrictions](components/designer-mcp-rs/README.md#проверка-прав-двух-учебных-пользователей) without 1C. Applying a single catalog read permission and testing the same query as two users requires a separate 8.3.18.1208 x86 training FileDB and a 32-bit Rust worker.

With the corresponding profiles, `saved_search_symbols` and `saved_get_context` cover previously observed modules. For unsaved text, `live_get_editor_context` reports callers and callees within one editor snapshot. Ambiguous links stay unresolved. Configuration-wide indexing is still planned. Syntax checking requires an optional external analyzer.

For a unique exported method in a common module, add an optional `incoming` object to `saved_get_context` or `live_get_context`. Supply `qualifier` (the name before the dot), `expected_sha256` (the target's `source_sha256`) and `revision` (saved revision or live `capture_version`). The search looks for qualified calls in other fresh observations of that same binding. It never combines saved and live sources. A name match is a candidate since a variable can have the same name as a module. Check `omitted_modules`, `valid_until` and `truncated` before relying on an empty or partial result.

`qualifier_matches_metadata` compares the qualifier with the common module name bound to its UUID in the validated descriptors. `total` includes all lexical matches. `metadata_candidates` counts name matches without a detected `receiver_conflict`. A parameter, a local or module variable, a loop variable or a simple assignment can introduce a conflict. The check is lexical and ignores execution order. `global_resolution` stays `UNVERIFIED`.

Run these examples on Windows x64 without a 1C session. The first two commands use synthetic modules and simulated editor receipts. The last runs a [Rust client](components/designer-mcp-rs/tests/stdio/template_batch.rs) against temporary XML files.

```powershell
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked bounded_context
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked incoming_
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked --test stdio template_batch::
```

`prepare_template_batch_change` checks 1–32 existing templates against two local snapshots. With `--template-batch` the default result stays in memory. An explicit profile output directory and unique change ID enable local creation of a new bundle. Use `--review-template-batch` with the same profile to verify a bundle after restart. Never retry a write with an unknown outcome. Neither mode writes to 1C.

## Start with a form in three commands

Open PowerShell at the repository root on Windows x64 with stable Rust, Cargo and the matching linker installed. The first build needs access to the Rust package registry or a populated cache. No 1C installation, Python, .NET, Core.As, Snegopat or AI account is needed for this example.

```powershell
cargo build --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked
cargo run --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked --example inspect_form
```

The [Rust client](components/designer-mcp-rs/examples/inspect_form.rs) creates a temporary read profile for [one synthetic XML file](examples/Form.xml), starts the server and calls `inspect_form_layout`. It checks the source hash and the parent of the field. Expect **Параметры → Период** (Parameters → Period). The fixture only demonstrates parsing. Keep it out of real configurations.

## What you can use

- Start `designer-mcp.exe` without arguments and call `designer_status` to see the current capabilities.
- With a form profile, inspect a managed Form.xml or an ordinary Form.bin, compare the two with `compare_form_layout` or produce an HTML diagram with `render_form_preview`. The diagram represents source structure. Actual rendering depends on the client.
- For a custom MCP client, use the PowerShell profile generator in the [Russian guide](README.md). Add the generated entry alongside existing servers. Only grant access to data you are willing to share with your client and its model provider.

## Prepare a new default catalog form

Run `cargo test --release --locked --test stdio nested::` from the component directory on Windows. The [example](components/designer-mcp-rs/tests/stdio/nested.rs) creates synthetic XML 2.11 and 2.20 fixtures without 1C. With `--nested-form-creation`, call `plan_change` and `prepare_nested_form_creation` to build four files against a pinned saved parent. Reopen with `--review-nested-form-creation` and call `nested_form_creation_status` to verify the result. The profile does not validate Git history or contact 1C. Testing imports requires a separate training database.

A separate `--apply-nested-form-creation` profile runs on two closed training FileDBs with a disposable repository and 1C 8.3.18.1208 x86. It checks capture ownership, loads the four files and validates seven files before and after the database update. A planned load-only stop needs the verified receipt for a separate update. On lost replies, query `operation_status`. An unknown outcome blocks automatic retries. The access and journal tests in a clean clone use temporary files only.

## Prepare object properties and subsystem membership

Run `cargo test --release --locked --test stdio descriptor::` in the component directory. The offline tests cover resetting a catalog default form, assigning a secondary document form and adding three members to a subsystem. The [preparation profile](components/designer-mcp-rs/README.md) creates a local bundle without importing it. A separate training FileDB check used 8.3.18.1208 x86. Only synthetic XML 2.20 was tested for the 8.3.27.1859 x64 target.

The [Boolean constant tests](components/designer-mcp-rs/tests/stdio/boolean.rs) exercise a pinned draft and an independent role policy. Run `cargo test --release --locked --test stdio boolean` from the component directory without 1C. A separate 8.3.18.1208 x86 training database is required for native verification. Preparation grants no capture or deployment rights.

On a dedicated 8.3.18.1208 x86 training pair, the host can authorize capture of the root and selected roles. After capture, `apply_boolean_constant_from_plan` loads the verified package and stops before database update. The update requires separate confirmation against the load receipt. See the [training workflow](components/designer-mcp-rs/README.md#захват-и-применение-булевой-константы-на-учебном-стенде).

The [document section example](components/designer-mcp-rs/examples/prepare_section.rs) runs without 1C. From the component directory, run `cargo build --release --locked` followed by `cargo run --release --locked --example prepare_section`. It adds order lines with a product reference and checks the package in a second MCP process. Only the document is included. Capture and application require a separate 8.3.18.1208 x86 training environment.

The [capture profile](components/designer-mcp-rs/README.md#захват-перед-изменением-свойств) checks the selected parents and captures them in one request without child forms. Loading requires a separate grant tied to the capture receipt. Offline tests cover permission boundaries and incomplete journals.

The separate [training-pair application profile](components/designer-mcp-rs/README.md) supports a verified pause after loading and a receipt-bound database update. Actual writes were checked on a dedicated 8.3.18.1208 x86 fixture. A clean checkout supports offline validation, refusal and journal tests.

## Check a report template offline

Use the [self-contained test client](components/designer-mcp-rs/tests/stdio/templates.rs) to try a spreadsheet and a data composition schema. This command creates synthetic XML files, starts the server and checks the resulting plans.

```powershell
cargo test --manifest-path components/designer-mcp-rs/Cargo.toml --release --locked --test stdio templates::
```

For your own existing report template, use two local snapshots with the [profile example](components/designer-mcp-rs/README.md). Run `designer-mcp.exe --report-template <absolute-profile-path> --sha256 <profile-sha256>`. The report and template descriptors must match across snapshots. Only the body in `Ext/Template.xml` may differ. The profile pins the SHA-256 of every input, including any UTF-8 BOM.

1. Call `prepare_template_change` with `sourceRoot`, `objectName`, `expectedUuid`, `expectedParentUuid`, `expectedTemplateType` and `expectedGoldTemplateSha256`. The last argument is the baseline template hash from `savedSha256`.
2. In the same process, call `prepare_report_template_deployment` with the returned `changeId`, `fingerprint` and a new `requestKey` of 32 lowercase hexadecimal characters. The server rechecks all six files and returns a plan for the selected template alone.

This mode keeps one preparation in memory. It never opens a database, checks out an object or imports a file. The result cannot establish that the database still matches your snapshot or authorize a write.

## Experimental features

With `--owned-editor`, `designer_session_identity` checks the existing Designer process that this server started for an artificial FileDB. An optional process ID only filters that child. A match grants no write permission. Live verification requires a separate lab. The offline tests use the test runner itself.

An isolated FileDB module deployment can now [verify a lost reply](components/designer-mcp-rs/README.md#сверка-после-потери-ответа-при-применении-модулей). With a complete receipt and matching saved sources, recovery can finish the local journal without repeating a 1C write.

Before launching 1C, the Windows server checks the system, user profile, application data and temporary directories. If your client clears the environment, preserve valid local paths for `SYSTEMROOT`, `WINDIR`, `PROGRAMDATA`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP` and `TMP`. A refusal such as `PLATFORM_ENV_TEMP` names the affected variable. No persistent PATH change is needed. A previous unknown operation still requires review.

The Windows owner can call `Preflight::review_exit` to match a closed training session to the original plan. Run `cargo test --locked --release --lib restoration` in the Rust component to check the format without 1C. A full review needs a previously closed 8.3.18.1208 x86 lab session, its independently retained receipt digest and the original trusted executable. A review never permits a retry.

On Windows x64 with PowerShell 7.2+, run `pwsh -NoProfile -File ./install.ps1 -BootstrapRust -CheckEditorComponents` for a read-only form example and a client configuration. Add `-Client Codex` to register the verified command with Codex CLI. See the [setup guide](docs/editor.md).

The [technical reference in Russian](components/designer-mcp-rs/README.md) covers saved modules, editor snapshots and a preapproved in-memory edit. The repository includes experimental editor library source and offline tests. Live editing still requires a separate session owner and transport. The 1C platform, compiled binaries and private profiles are outside this repository.

The target for 1C 8.3.27.1859 is **x64 only**. Local client file checks are available. Live reading and editing on that version are still unverified. Separate lab tests on 8.3.18.1208 x86 apply only to that environment. Keep experimental features on disposable synthetic data. Editing memory, saving, updating the database and committing to a repository are separate operations. If a write outcome is unknown, investigate before taking further action.

Questions and reproducible examples in English or Russian are welcome in [Issues](https://github.com/yolatherola/1c-designer-mcp-rs/issues).
