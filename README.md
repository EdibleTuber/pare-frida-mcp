# pare-frida-mcp

An MCP worker that gives the PARE reverse-engineering agent Frida 17
dynamic-instrumentation tools for Android. It serves over stdio or HTTP, so it
can run on whichever machine the device is attached to.

## Role in the RE loop

These tools serve the **Verify** beat of PARE's reverse-engineering loop ([Orient → Enumerate → Hypothesize → Verify → Re-orient](https://github.com/EdibleTuber/PARE#the-re-loop)) — dynamic analysis *confirms* the hypothesis that static analysis ([`pare-apk-mcp`](https://github.com/EdibleTuber/pare-apk-mcp)) formed, rather than re-discovering it:

- **Verify (observe)** — `java_hook` installs an observing hook and `read_hook_events` reads what it captured after the operator triggers the in-app action. An empty read means "not triggered yet," **not** a dead-end — trigger and read again.
- **Verify (object state)** — `java_read_fields` reads an object's instance and static fields as they are now. Use it when a hooked method ran but returned nothing useful.
- **Verify (compute)** — `execute_script` evaluates JS in an attached session, in a bare QuickJS runtime with no Java bridge. It suits byte math and decoding: the script's completion value comes back as `value`. It still needs a live session.

When Verify surfaces something static didn't predict (a runtime-only class, a native call), that is a lead back to static — PARE **Re-orients**. PARE is the hub that drives these tools and carries the loop — see [PARE](https://github.com/EdibleTuber/PARE).

## Status

Android only. The tools cover device and process discovery, attach/detach,
enumeration of modules, exports, classes and methods, Java hooks, Java object
state, ad-hoc scripts, and memory read/write. iOS, SSL/root/jailbreak bypasses,
a script vault and `scan_memory` are not implemented.

[`contract.py`](src/pare_frida_mcp/contract.py) is the authoritative list of
tools and risk tiers. In a PARE session, use `/worker tools frida`.

### Known limitations

- **Hook events live in memory only.** Each session has a fixed-size ring
  buffer, so a chatty hook evicts old events. `read_hook_events` reports how
  many were `lost`. Reads don't consume events, and detaching discards them.
  Long-term storage is PARE's capture store, not this worker.
- `load_script` only reports the bundled script, which is loaded on attach.
- `PARE_FRIDA_CAPTURE_DIR`, `PARE_FRIDA_BLOB_THRESHOLD` and
  `PARE_FRIDA_MAX_DISK_PER_SESSION` are parsed but have no effect. They are
  left over from an on-disk store this worker no longer has.
  `PARE_FRIDA_MAX_TOOL_BYTES` (default `4096`) is still used: it helps set how
  much one `read_hook_events` call returns.

## Install

```bash
pip install -e ".[dev]"
make agent     # compiles the bundled Frida agent (TS -> dist/agent.js)
```

The bundled `dist/agent.js` is committed, so `make agent` is only needed when
the TS source changes.

## Registering with PARE

PARE's `workers.yaml` already has a `frida:` entry. It expects the worker on
the machine that has the device, reached over the tailnet:

```yaml
workers:
  frida:
    endpoint: http://<worker-host>:9101/mcp
    transport: streamable_http
    connect_timeout: 20
    read_timeout: 60
    risk_default: low
    autoload: false        # required for a networked worker
    capability_tags: [mobile, dynamic, android, frida]
```

Start the worker there, then run `/worker load frida` in PARE:

```bash
AGENT_WORKER_TRANSPORT=http AGENT_WORKER_HOST=tailscale0 \
  AGENT_WORKER_PORT=9101 pare-frida-mcp
```

There is no authentication, so the bind address is the access control. See
[`pare-worker-kit`](https://github.com/EdibleTuber/pare-worker-kit) for these
variables, and PARE's
[Frida quickstart](https://github.com/EdibleTuber/PARE/blob/main/docs/frida-quickstart.md)
for the full setup. With no variables set, the worker serves over stdio, and
PARE can launch it with `command:` and `transport: stdio` instead.

### Risk tiers

Each tool advertises its own tier, and PARE enforces it: `high` tools need
operator approval, and `critical` ones also need a justification.

| Tier | Tools |
|---|---|
| `critical` | `execute_script` |
| `high` | `java_hook`, `java_read_fields`, `read_memory`, `write_memory` |
| `medium` | `attach`, `detach`, `load_script` |
| `low` | everything else |

PARE also pins `frida_execute_script` and `frida_write_memory` under
`risk_overrides` in `workers.yaml`, so those two stay gated even if a worker
build under-reports its tiers.

## Tests

```bash
pytest                  # everything; device tests skip without a USB device
pytest tests/device/    # real-device flows only
```

## Layout

- `src/pare_frida_mcp/` — Python package
  - `contract.py` — single source of tool metadata (`TOOL_SPECS`, tiers, schemas)
  - `server.py` — FastMCP entry point (stdio or HTTP, via `pare-worker-kit`)
  - `tools.py` — tool handlers, wired to `core/` and `android/`
  - `core/` — devices, sessions and their event buffers, scripts, memory
  - `android/` — Java hooks and introspection
  - `agent/` — TS source for the in-target Frida agent (compiled to `dist/agent.js`)
- `docs/superpowers/` — design specs and implementation plans

## License

MIT. See [`LICENSE`](LICENSE). The bundled Frida agent includes
third-party code under other licenses, listed in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
