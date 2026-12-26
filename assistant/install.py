#!/usr/bin/env python3
"""Register the Remora MCP server with Claude Code and Claude Desktop.

  python install.py             register with whichever is installed
  python install.py --remove    undo

Existing settings are kept; the Desktop config is backed up before a change.
"""
import glob
import json
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER = os.path.join(HERE, "remora_mcp.py")


def claude_code(remove):
    exe = shutil.which("claude")
    if not exe:
        return "not found, skipped"
    subprocess.run([exe, "mcp", "remove", "--scope", "user", "remora"], capture_output=True)
    if remove:
        return "removed"
    done = subprocess.run([exe, "mcp", "add", "--scope", "user", "remora", "--", sys.executable, SERVER],
                          capture_output=True, text=True, errors="replace")
    return "registered" if done.returncode == 0 else "FAILED: " + (done.stderr or done.stdout).strip()


def desktop_dirs():
    found = [os.path.join(os.environ.get("APPDATA", ""), "Claude")]
    # Store/MSIX installs keep a private copy of AppData
    found += glob.glob(os.path.join(os.environ.get("LOCALAPPDATA", ""), "Packages", "Claude_*",
                                    "LocalCache", "Roaming", "Claude"))
    return [d for d in found if os.path.isabs(d) and os.path.isdir(d)]


def claude_desktop(folder, remove):
    path = os.path.join(folder, "claude_desktop_config.json")
    config = {}
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8-sig") as f:
                config = json.load(f)
        except ValueError:
            return "FAILED: existing config is not valid JSON, left untouched"
    if not isinstance(config, dict) or not isinstance(config.get("mcpServers", {}), dict):
        return "FAILED: unexpected config layout, left untouched"
    servers = config.setdefault("mcpServers", {})
    wanted = None if remove else {"command": sys.executable, "args": [SERVER]}
    if servers.get("remora") == wanted:
        return "nothing to change"
    if remove:
        del servers["remora"]
    else:
        servers["remora"] = wanted
    if os.path.exists(path):
        shutil.copy2(path, path + time.strftime(".%Y%m%d-%H%M%S.bak"))
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    os.replace(path + ".tmp", path)
    return "removed" if remove else "registered (restart Claude Desktop)"


def main():
    remove = "--remove" in sys.argv[1:]
    results = [("Claude Code", claude_code(remove))]
    results += [("Claude Desktop", claude_desktop(d, remove)) for d in desktop_dirs()] or [("Claude Desktop", "not found, skipped")]
    for name, result in results:
        print("%-15s %s" % (name + ":", result))
    built = any(os.path.isfile(os.path.join(HERE, "..", "bin", c, "remora_hook.exe")) for c in ("Release", "Debug"))
    if not remove and not built and not os.environ.get("REMORA_EXE"):
        print("Note: remora_hook.exe is not built yet. Run build.bat release.")
    return 1 if any(r.startswith("FAILED") for _, r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
