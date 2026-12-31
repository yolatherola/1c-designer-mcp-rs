# 1C Designer MCP for Windows x64

[Русский](README.md) · [Changes](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [MIT](LICENSE)

A local [Model Context Protocol](https://modelcontextprotocol.io/) server written in Rust for developers working with 1C:Enterprise. It speaks JSON-RPC over standard input and output.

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

## Experimental features

The [technical reference in Russian](components/designer-mcp-rs/README.md) covers saved module selection, editor snapshots, a single authorized in-memory change to a common module and a separate BSL syntax worker. These modes need extra components or test fixtures. The 1C platform, editor libraries, external transport, production credentials and private profiles are outside this repository.

The target for 1C 8.3.27.1859 is **x64 only**. Local client file checks are available. Live reading and editing on that version are still unverified. Separate lab tests on 8.3.18.1208 x86 apply only to that environment. Keep experimental features on disposable synthetic data. Editing memory, saving, updating the database and committing to a repository are separate operations. If a write outcome is unknown, investigate before taking further action.

Questions and reproducible examples in English or Russian are welcome in [Issues](https://github.com/yolatherola/1c-designer-mcp-rs/issues).
