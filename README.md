# Remora Hook

Win64 API monitor that hooks a target process using Export Address Table (EAT) and Import Address Table (IAT) patching -- no code modification on API bodies, no debugger attachment. Works with both normally compiled executables and heavily obfuscated, packed binaries with multiple unpacking layers, so you get a useful API log without fighting the protector first.

![RemoraHook Demo](img/demo.gif)

## Features

- **Three-tier hooking** -- bootstrap via LdrLoadDll inline patch, IAT patching for imports, EAT patching for dynamic resolution
- **80+ monitored APIs** -- file, process, memory, registry, network, HTTP, TLS (Schannel), certificate, signature and crypto operations
- **Data capture** -- sent and received socket data, TLS plaintext, hash inputs and keys, shown as hex + ASCII (Config -> Buffer Capture)
- **Offset / signature hooks** -- hook an internal, non-exported function by module+offset or byte signature via remora_hooks.ini; captures its arguments
- **Behaviour findings** -- correlates API activity into named leads (code injection, rogue root CA, runtime unpacking, dropper, persistence, ransomware, exfiltration); View -> Sandbox Report or the assistant's `detect`
- **Hidden code scan** -- finds injected or unpacked programs that belong to no module, also in processes the target wrote into
- **English and Turkish interface** -- follows the Windows language; change it in Config -> Language
- **Assistant control** -- optional local control channel and MCP server, see [docs/ASSISTANT.md](docs/ASSISTANT.md)
- **Jail system** -- per-hook Allow/Log/Block/Ask policy with pattern-based rules
- **Colored log output** -- Rich Edit control with per-category coloring and file logging
- **Built-in tools** -- disassembler with symbol resolution, memory viewer, string scanner, auto memory dump

## Build

**Requirements:** Windows 10/11 x64, Visual Studio 2022 or later

Open `RemoraHook.sln` in Visual Studio 2022 and build the x64 Debug or Release configuration. Output goes to `bin\Debug\` or `bin\Release\`. Or run `build.bat` from the repo root for a command-line debug build.

> **Note:** If Windows Defender flags the hook DLL or injection, add the project folder as an exclusion.

## Usage

```
remora_hook.exe <target.exe> [args...]
```

Or drag and drop an executable onto the Remora window.

Add `--control` as the first argument to let a script or assistant drive Remora ([docs/ASSISTANT.md](docs/ASSISTANT.md)).

### What TLS capture does not see

- TLS libraries linked into the program or shipped as their own DLL (OpenSSL, mbedTLS, BoringSSL): only encrypted socket data is visible
- Overlapped `WSARecv` calls that finish later: the call is logged as pending, without its data
- Code that uses direct syscalls or resolved API addresses before the hooks were installed

## This software uses

- [Zydis](https://github.com/zyantific/zydis) -- Fast x86/x86-64 disassembler library (MIT License)

## License

MIT
