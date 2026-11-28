# Windows API

**Tools > Windows API** opens a browser of the functions and types of Windows, taken from Microsoft's Win32 metadata (`Windows.Win32.winmd`). It also includes the WDK's (`Windows.Wdk.winmd`) when present.

![The Windows API window, with CreateFileW and its documentation](images/windows-api.png)

## What it shows

- **C declarations** of functions, enums and their values, structs (with field offsets), unions, callbacks, constants and COM interfaces
- The DLL that exports each function, its header, whether it sets the last error, and the Windows version it requires
- Related functions (the A/W variants and newer versions), with links
- **Microsoft's documentation** of the selected entry below its declaration (via WebView2), or **Open in Browser**. When there is no direct page, the browser searches for one.

## Navigating

The navigator on the left has these pages:

| Page | Contents |
|------|----------|
| Search | Everything: functions, types, constants, GUIDs. Supports patterns. |
| Namespaces | The metadata's namespaces (`Windows.Win32.Storage.FileSystem`...) as a tree |
| Used By | Where the selected type is used |
| Favorites | Entries you starred |
| History | Entries you viewed |
| Imports | The functions the open file imports |

Click a type in a declaration to follow it. Back and Forward retrace your steps. Each entry opens in a tab, and a single click previews it in a reusable tab. **References** lists the places in the open file that call the selected function. For a struct, three views are available:

- **Declaration** (the default)
- **Layout** (Ctrl+Shift+L): the offset and size of each field on the file's machine
- **Compare** (Ctrl+Shift+M): the layouts on x86, x64 and ARM64 side by side

**Single Line** writes function declarations on one line.

Declarations can also be copied as C#, Rust or Python.

## Windows API Explorer

The same browser is also a standalone application, `Win32ApiExp.exe`, which **Tools > Windows API Explorer** launches. It needs no PE file and can be used on its own to look up any Windows API.
