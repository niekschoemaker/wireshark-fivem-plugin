# FiveM Wireshark Dissector – C++ Plugin

A compiled Wireshark dissector for the **FiveM/CitizenFX** ENet-based network
protocol, converted from the original Lua plugin to C++.

Registers on UDP ports **30120**, **30126**, **30095**.

---

## Decoded protocol fields

| Layer | Fields |
|-------|--------|
| ENet header | Peer ID, Session ID, Flags (compressed / sent-time) |
| ENet commands | Acknowledge, Connect, Verify-Connect, Disconnect, Ping, Send-Reliable, Send-Unreliable, Send-Fragment, Send-Unsequenced, Bandwidth-Limit, Throttle-Configure |
| FiveM messages | Message type (hash → name), Packed-Clones data |
| RPC Native | Native game hash, Resource hash |
| Latent / Reassembled event | Event ID, Packet ID, Total packets, Fragment size, nibble-aligned event name |
| Server / Net event | Event name (length-prefixed) |
| Game event | Target player count, Event type (87 known types) |

---

## Prerequisites

| Tool | Required version | You have |
|------|-----------------|----------|
| **Visual Studio** (C++ workload) | 2019 or 2022 | VS on `F:\` with MSVC 14.29 + 14.43 |
| **CMake** | ≥ 3.16 | 3.27.1 |
| **Python** | 3.x | 3.10 / 3.14 |
| **Wireshark** (installed) | 3.6.1 | `C:\Program Files\Wireshark` |

> The plugin must be compiled with **MSVC** to be ABI-compatible with the
> official Wireshark 3.6.1 Windows release.  TDM-GCC is *not* recommended.

---

## Quick start (automated)

```powershell
cd C:\Users\niek-\projects\wireshark-fivem-plugin
.\setup.ps1
```

The script will:
1. Download the Wireshark 3.6.1 source tarball to `C:\dev\wireshark-build\`.
2. Copy the plugin source into the Wireshark source tree.
3. Run CMake configure (downloads GLib and other build dependencies
   automatically via Wireshark's `tools/win-setup.ps1`).
4. Build **only** the `fivem` plugin target.
5. Copy `fivem.dll` to `%APPDATA%\Wireshark\plugins\3.6\epan\`.

Restart Wireshark to load the new plugin.

---

## Manual build (in-tree)

If the automated script doesn't suit your setup:

1. **Get the source**

   ```powershell
   cd C:\dev
   curl -LO https://2.na.dl.wireshark.org/src/all-versions/wireshark-3.6.1.tar.xz
   tar -xf wireshark-3.6.1.tar.xz
   ```

2. **Copy plugin files**

   ```powershell
   mkdir C:\dev\wireshark-3.6.1\plugins\epan\fivem
   copy packet-fivem.cpp C:\dev\wireshark-3.6.1\plugins\epan\fivem\
   copy CMakeLists.txt    C:\dev\wireshark-3.6.1\plugins\epan\fivem\
   ```

3. **Patch the parent CMakeLists.txt** – add
   `add_subdirectory(fivem)` inside
   `C:\dev\wireshark-3.6.1\plugins\epan\CMakeLists.txt`.

4. **Prepend** `set(BUILDING_IN_TREE TRUE)` to the copied
   `plugins/epan/fivem/CMakeLists.txt`.

5. **Configure & build**

   ```powershell
   cd C:\dev\wireshark-3.6.1
   mkdir build; cd build

   # Download dependencies (run once)
   powershell -ExecutionPolicy Bypass -File ..\tools\win-setup.ps1 `
       -Destination C:\Development -Platform win64

   cmake -G "Visual Studio 17 2022" -A x64 ..
   cmake --build . --target fivem --config RelWithDebInfo
   ```

6. **Install**

   ```powershell
   copy run\RelWithDebInfo\plugins\3.6\epan\fivem.dll `
        "$env:APPDATA\Wireshark\plugins\3.6\epan\"
   ```

---

## File overview

| File | Purpose |
|------|---------|
| `packet-fivem.cpp` | Complete dissector source (C++ with `extern "C"` Wireshark API) |
| `CMakeLists.txt` | Dual-mode build file (in-tree or standalone) |
| `setup.ps1` | Automated setup, build, and install script |

---

## Verifying the build

After installing and restarting Wireshark:

1. **Help → About Wireshark → Plugins** – look for `fivem.dll`.
2. Apply display filter `fivem` on a capture with FiveM traffic.
3. Expand the **FiveM** tree in the packet details pane.
