# `decrypthub-vmp-core` Documentation (English)

**English** | [简体中文](../zh-CN/README.md) · [Documentation Portal](../README.md) · [Repository Root](../../README.md)

---

## Reading Paths by Role

- **New users & reverse engineers**: Start with [Quickstart](./getting-started/quickstart.md), then walk through [Static Analysis & Hybrid Emulation](./guides/static-and-emulation.md) and [Trace Analysis, Devirtualization & SSA/MBA](./guides/trace-and-devirt.md).
- **AI Agent & MCP users**: Review [Quickstart (Standalone MCP)](./getting-started/quickstart.md#standalone-offline-mcp-server) and bookmark the [MCP Tools Reference](./reference/mcp-tools.md).
- **ADH / IDH host maintainers**: Read [System Overview & 18-Module Map](./architecture/overview.md), [Data Contracts](./architecture/data-contracts.md), and [Host Integration (`LiveBridge`) & Oracle Verification](./guides/host-integration.md).
- **Core contributors & release engineers**: Read [Testing, Cross-Language Parity & Releases](./development/release-and-testing.md) alongside [CONTRIBUTING.md](../../CONTRIBUTING.md).

---

## Directory Structure

### Getting Started
- [Quickstart](./getting-started/quickstart.md) — Prerequisites, installation, standalone stdio MCP server setup, and first end-to-end Python workflow.

### Architecture
- [System Overview & 18-Module Map](./architecture/overview.md) — Four-stage VMP analysis pipeline, layered 18-module architecture, memory map of the Unicorn workbench, and platform-isolation boundaries.
- [Binary, Snapshot & TraceDB Data Contracts](./architecture/data-contracts.md) — Supported ELF64/Mach-O relocation formats, `emu_bundle/` v1 specification, JSONL trace formats, and the `adh-tracedb/v6-compat` Golden Contract.

### User Guides
- [Static Analysis & Hybrid Emulation](./guides/static-and-emulation.md) — Binary triage, SQLite index caching, `emu_bundle/` workflows, Lazy Live-Fetch, `hook_pcs`, opcode probing, and crypto schedule recovery.
- [Trace Analysis, Devirtualization & SSA/MBA](./guides/trace-and-devirt.md) — Choosing `full` / `edge` / `dispatcher` trace modes, VMP architecture profiling, virtual CFG & Pseudo-C lifting, backward taint slicing, and TraceDB export/merge.
- [Host Integration (`LiveBridge`) & Oracle Verification](./guides/host-integration.md) — Wiring `LiveBridge` in ADH/IDH, platform-scoped MCP schemas, custom `arg_template` ABIs, and Stage-4 N-vector Oracle verification.

### Reference
- [MCP Tools Reference](./reference/mcp-tools.md) — Authoritative parameter schemas, modes, annotations, and output contracts for all 9 `vmp_*` tools.
- [Python Public API & 18-Module Reference](./reference/python-api.md) — Every top-level export in `decrypthub_vmp_core.__all__` and module-by-module responsibilities.

### Development
- [Testing, Cross-Language Parity & Releases](./development/release-and-testing.md) — Local test execution (including Windows `faulthandler` handling), ADH TypeScript parity verification, CI matrix, and PyPI release ordering.
