# Code Analysis

Total PE disassembles x86, x64 and ARM64 code (with [Capstone](https://www.capstone-engine.org/)) and decompiles it to C (with Ghidra's decompiler). Names come from PDB symbols when they exist. Without symbols, names come from exports, library signatures, RTTI and the analyses described below.

## Opening code

| Command | What it does |
|---------|--------------|
| **PE > Disassemble Entry Point** | Disassembles the entry point |
| **PE > Disassemble Function** | Disassembles a function chosen by name or address |
| **PE > Decompile Function** | Decompiles a function to C |
| **PE > Disassembly and C Side by Side** | Shows both, with the lines kept aligned |
| **View > Disassemble** | Disassembles the selected item (a section, an export, an address...) |
| **Edit > Go to** (Ctrl+G) | With **Show as disassembly**, disassembles at an RVA, VA or file offset |

The function dialogs list the functions whose names match what you type (exports, symbols and functions you have renamed), with their parameters. With nothing typed, they list the functions you opened last. Typing part of an address lists the functions there, including those without names.

![Disassembly and decompiled C side by side](images/side-by-side.png)

## Disassembly

- Symbol names for calls, jumps and data references, and the strings that instructions point to
- Switch tables decoded (x86 and x64)
- ARM64 addresses built with `adrp` + `add` / `ldr` resolved to their targets
- Calls through Control Flow Guard's dispatch shown as the calls they make (also without symbols: the dispatch function is found from the load configuration)
- Stubs that jump to an import (`jmp [__imp_X]`) named for the import
- GUIDs of Windows in the data named from the Win32 metadata (`IID_IFileOpenDialog`, `CLSID_FileOpenDialog`, `FOLDERID_...`)

Press **Enter** (or double-click) to follow a call or jump, **X** for cross references, **G** for the flow graph, and **;** to add a comment.

## Flow graphs and call graphs

![The flow graph of wWinMainCRTStartup](images/flow-graph.png)

A function's **flow graph** shows its basic blocks, with green and red edges for conditional branches taken and not taken. Open it with **G** in disassembly or decompiled C, or from the context menu. The overview in the corner shows where you are in a large graph. The **call graph** shows which functions a function calls. Both can be saved as SVG (Ctrl+S).

## Decompiled C

The decompiler produces C from Ghidra's engine, and Total PE improves what it produces:

- **Rename and retype**: **N** renames a variable or function and **Y** changes a variable's type. Names, types, comments (**;**) and bookmarks (Ctrl+B) are saved for the file.
- **Windows API prototypes**: calls to Windows functions get their prototypes from the Win32 metadata. Constants are shown by name (flags, `HRESULT`, `NTSTATUS`...). When a value matches several names, the tooltip lists them and the context menu chooses another.
- **Exception handling**: `__try` / `__except` / `__finally` regions and C++ `try` / `catch` blocks are reconstructed (x64 and ARM64 from the exception data, `__C_specific_handler` and `__CxxFrameHandler3`/`4`; x86 from the handler the prologue registers and the try levels the code sets). The code of handlers that are separate functions is shown inside them.
- **PDB locals**: local variables from the PDB keep their names, including those that optimized code keeps in registers (x86, x64).
- **COM**: a variable that receives an interface (`CoCreateInstance(..., &IID_IFoo, &p)`, `QueryInterface`) becomes a pointer to that interface, and its method calls are named: `pFoo->lpVtbl->Show(pFoo, ...)`.
- **Documentation**: the context menu opens the documentation of a Windows function (for a constant, the documentation of the function it is passed to).

![DriverEntry of beep.sys, decompiled](images/decompile-driver.png)

## Functions

![Functions](images/functions.png)

The Functions view lists every function the analysis found, with its address, size, the number of functions it calls, its section and where it was found: symbols, exports, unwind information, calls, the entry point or library signatures. Filter by name or address and double-click to disassemble.

## Library signatures

Without symbols, the functions of Visual C++'s static libraries (the CRT, the C++ standard library, the runtime, ATL, and the kernel libraries of the WDK) are recognized by signatures of their code and named. The decompiler gives them prototypes:

- C++ functions get a prototype from their decorated name: `void std::_Xlength_error(char const *)`
- C functions get the prototypes of the C runtime and the kernel libraries: `memset(&config, 0, 0x60)`
- x86 functions get the calling convention from their decoration: `@__security_check_cookie@4` is `__fastcall`

**Tools > Add Library Signatures** makes signatures from your own static libraries (`.lib`, `.obj`) so their functions are named too. They are stored in `%LOCALAPPDATA%\TotalPE\Signatures`.

## C++ classes

![C++ classes recovered from RTTI](images/classes.png)

The Classes view lists the classes that have virtual functions, recovered from Visual C++'s run-time type information (x64, x86 and ARM64), without symbols. It shows each class's base classes and vtables (`Class::vftable`). Virtual functions are named `Class::vfunc_N` after the class that declares them.

In decompiled C, a virtual function's `this` is a pointer to its class, and `vftable` points to a structure of its virtual functions. A vtable of a COM interface (from the Win32 metadata or the file's type library) gets the interface's method names and prototypes.

## Cross references

Cross references are computed in the background (the status bar shows their count). They answer questions like these:

- Who calls this function?
- Where is this import used?
- Which code references this string?
- Who uses this address?

Press **X** on a disassembly line, or use the context menu of a function, import or string.
