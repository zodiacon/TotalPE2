# Getting Started

## Installation

Download the zip of the latest release from the [Releases](https://github.com/zodiacon/TotalPE2/releases) page and extract it to a folder. Then run `TotalPE.exe`. No installation is needed. The zip includes the DLLs Total PE needs (`msdia140.dll` and `symsrv.dll` for symbols), so keep the extracted files together.

## Requirements

- Windows 10 or later, x64.
- [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/) to show Microsoft's documentation inside the Windows API window. It ships with Windows 11. The documentation can also be opened in the default browser.
- `msdia140.dll` and `symsrv.dll` next to `TotalPE.exe` to load PDB symbols. The release zip includes them.
- `Windows.Win32.winmd` (and optionally `Windows.Wdk.winmd`) next to `TotalPE.exe` for Windows API prototypes in the decompiler and the Windows API window. See [Building](building.md#win32-metadata).

## Opening files

Open a file in any of these ways:

- **File > Open** (Ctrl+O), or **File > Open in a New Window**
- Drag and drop a file onto the window
- **File > Recent Files**. The list is shared by all running instances.
- From the command line: `TotalPE.exe <path>`

The kind of file is detected from its contents, so a renamed DLL or an extensionless ELF binary still opens correctly. **File > Run As Administrator** restarts Total PE elevated, which some files under `System32` need.

## The window

![The main window](images/summary.png)

- **Explorer** (left): a tree of everything in the file. It lists the headers, sections, data directories, resources and analysis views, plus the disassembly and decompiled functions you open. Toggle it with **View > Explorer**.
- **Tabs** (right): each view opens in a tab. Views can be split into horizontal or vertical tab groups (**Window > New Horizontal / Vertical Tab Group**) and moved between groups. **Window > Reset Window Layout** restores the default layout.
- **Status bar**: details about the active view, such as counts, the import hash or the progress of background work (symbols, cross references).

The first tab is the **summary** of the file: its size, MD5/SHA-1/SHA-256, import hash (imphash), ssdeep and TLSH fuzzy hashes, the checksum verified against the header, machine, subsystem, characteristics, entry point, version information and symbol status.

The **PE** menu opens the analysis views directly: Exports, Imports, Sections, Directories, Resources, Manifest, Version, Overlay, Strings, Functions, Classes, Driver, COM, RPC, WinRT, .NET Types, Debug, Security, Security Summary, YARA Matches and Capabilities.

## Navigation

| Action | How |
|--------|-----|
| Back / Forward | Alt+Left / Alt+Right, or the toolbar arrows |
| Go to an address | **Edit > Go to** (Ctrl+G). It accepts an RVA, a VA or a file offset, shown as hex or as disassembly. |
| Go anywhere | **Edit > Go Anywhere** (Ctrl+P). Type part of a name to jump to an address, a view, a function, an import, a type, a string... |
| Search all | **View > Search All** (Ctrl+Shift+F). Searches imports, exports, strings, resources, symbols and section names together. |
| Find in the current view | Ctrl+F, then F3 / Shift+F3 |
| Bookmarks | Ctrl+B toggles a bookmark, F2 / Shift+F2 go to the next or previous one, **View > Bookmarks** lists them |
| Comments | `;` adds a comment to an instruction in disassembly or decompiled code |

Go Anywhere searches an index of the whole file as you type:

![Go Anywhere](images/go-anywhere.png)

Search All shows its results grouped by kind. Double-click a result to go to it:

![Search All](images/search-all.png)

## Saving and exporting

- **File > Save** (Ctrl+S) saves what the active view shows: a list as CSV or text, a text view as text, the bytes of a hex view, a flow graph as SVG, a resource in its native format (`.ico`, `.cur`, `.bmp`...).
- **File > Export List** (Ctrl+Shift+S) saves any list as CSV or tab-separated text.
- Any section or resource can be saved to a file from its context menu.

## Options

| Option | Description |
|--------|-------------|
| **Options > Dark Mode** | Switches between the light and dark themes |
| **Options > Application Font** | The font of lists, trees and edit boxes |
| **Options > Code Font** | The font of disassembly, C/C++, IDL, IL, XML, INF and text views |
| **Options > Colors** | The color (and bold) of each syntax element of disassembly, C/C++/C#/IDL, IL, XML/HTML and INF, separately for the light and dark themes |
| **Options > Symbols** | Symbol server URL, local cache directory, extra symbol paths, and whether to use `_NT_SYMBOL_PATH`. **Microsoft Defaults** fills in the public Microsoft symbol server. |
| **Options > Always On Top** | Keeps the window above other windows |

![Dark mode, with disassembly and decompiled C side by side](images/dark-mode.png)

Settings are stored per user under `HKEY_CURRENT_USER\SOFTWARE\ScorpioSoftware\TotalPE`. Total PE supports per-monitor DPI, so moving the window to a monitor with a different scale factor keeps text crisp.

## Keyboard shortcuts

### Global

| Keys | Command |
|------|---------|
| Ctrl+O | Open |
| Ctrl+N | New window |
| Ctrl+S | Save the active view |
| Ctrl+Shift+S | Export the active list |
| Ctrl+F, F3, Shift+F3 | Find, find next, find previous |
| Ctrl+Shift+F | Search All |
| Ctrl+G | Go to address |
| Ctrl+P | Go Anywhere |
| Alt+Left, Alt+Right | Back, Forward |
| Ctrl+B | Toggle bookmark |
| F2, Shift+F2 | Next / previous bookmark |
| Ctrl+Shift+H | Show the current resource as hex |
| F6, Shift+F6 | Next / previous pane |
| Ctrl+F4 | Close the tab |

### Disassembly

| Keys | Command |
|------|---------|
| Enter (or double-click) | Follow the call or jump target |
| X | Cross references to the address of the line |
| G | Flow graph of the function |
| ; | Comment the instruction |

### Decompiled C

| Keys | Command |
|------|---------|
| N | Rename the variable or function at the caret |
| Y | Change the type of the variable at the caret |
| G | Flow graph of the function at the caret, or of the one shown |
| ; | Comment the line |
