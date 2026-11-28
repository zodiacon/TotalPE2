# PE Files

Total PE handles executables, DLLs and drivers, 32 and 64 bit, for x86, x64 and ARM64.

## Headers

The DOS header, NT (file) header and optional header are shown as structures with their fields decoded. The **Rich header** lists the tools that built the file (compiler and linker versions), and Total PE checks its key.

The summary tab is described in [Getting Started](getting-started.md#the-window).

## Sections

![Sections](images/sections.png)

Each section shows its address, sizes, characteristics and **entropy**. High entropy (close to 8) suggests packed or encrypted data. A section can be opened as hex or disassembly, or saved to a file.

## Data directories

| Directory | What is shown |
|-----------|---------------|
| Exports | Names, ordinals, RVAs and forwarders |
| Imports | Modules and functions. API sets are resolved to their host DLLs, and imports by ordinal are named. |
| Delay imports, bound imports, IAT | Their entries |
| Resources | See [Resources](#resources) |
| Exceptions | Function table entries, with the x64 unwind information decoded: prolog codes, frame register, handler and chained functions |
| Security | Authenticode signatures and certificate chains, decoded and verified |
| Base relocations | Blocks and entries |
| Debug | Debug directory entries: CodeView (PDB path, GUID, age), POGO, repro, ex-DLL characteristics... |
| TLS | The TLS directory and its callbacks |
| Load configuration | All fields, and the **Control Flow Guard** tables: CFG functions with their flags (suppressed, export suppressed, XFG...), address-taken IAT entries, long jump targets and EH continuation targets |
| CLR | The .NET header, metadata streams and **.NET Types** |
| Global pointer | Its value |

![Imports, with a function selected](images/imports.png)

Select a module to list the functions imported from it. Cross references show where the code uses each import.

## Resources

Resources are rendered in their natural form, not just as bytes:

- Version information, manifests, string tables, message tables and accelerators
- Dialogs and menus, drawn as they look
- Icons and cursors (single, groups and animated). They can be exported as `.ico` / `.cur` files.
- Bitmaps and images (PNG, JPEG, GIF), with transparency. Bitmaps are saved with a file header, so they open as `.bmp` files.
- Text resources (XML, HTML, INF scripts of `REGINST`, registry scripts, plain text), with syntax highlighting
- Type libraries, shown as IDL
- ETW provider manifests (`WEVT_TEMPLATE`): events, templates and their fields, channels, levels, tasks, opcodes, keywords and value maps, with their message texts
- Fonts, with a preview

![The version resource of regedit.exe](images/version.png)

**View > Resource as Hex** (Ctrl+Shift+H) or **Open as Hex** on a resource's tree item shows the raw bytes of any resource, with their file offsets.

## Strings

![Strings](images/strings.png)

The Strings view lists the ASCII and UTF-16 strings of the whole file with their offset, RVA and section. You can filter by text, by encoding and by minimum length. **Used Only** keeps the strings the code references, and each string links to the code that uses it.

## Overlay

Data after the last section (installers, appended archives, signatures...) is identified by its format and shown with its entropy and hashes.

## Anomalies

Heuristics point out what looks unusual or malformed. Examples include overlapping sections, a `SizeOfImage` that does not match the sections, an entry point in an odd place (or none), an implausible link time stamp, TLS callbacks that run before the entry point, a Rich header that fails its checksum, an overlay with the entropy of compressed data, and known packers. Each anomaly has a severity:

- **Info**: unusual, but common and usually harmless
- **Warning**: suspicious, or a sign of a packed or damaged file
- **Error**: the file is malformed

## Symbols

PDB symbols for functions, data, types and enums load in the background. Configure the symbol path in **Options > Symbols**. A symbol server downloads missing PDBs into the local cache. Types from the PDB can be shown as C declarations.

## Hex view

![The whole file in hex, with the regions of the file and the data inspector](images/hex.png)

**PE > Entire File in Hex** opens the file in the hex editor:

- The file's structure (headers, sections, directories, overlay) is highlighted and listed as regions
- A **data inspector** decodes the bytes at the caret as integers, floats, times, GUIDs and strings
- Bookmarks, search (hex bytes with `??` wildcards, ASCII/UTF-8 or UTF-16 text), box selection
- Copy as hex, a C array, Base64 and more. Bytes can be shown in other bases, and big endian is supported.

## Comparing two files

**File > Compare With** compares the open PE file with another. It compares the file itself, the headers, data directories, sections (and their contents), imports, exports, resources, version and debug information. Differences are colored. **Show Unchanged** includes the items that are the same. Double-click an item to open it in the file.

![Comparing the x64 and x86 notepad.exe](images/compare.png)

The same comparison is available from the command line as [`tpe diff`](tpe.md#tpe-diff).
