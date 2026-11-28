# Other File Formats

## ELF files

![bash, an ELF executable](images/elf.png)

Total PE opens Linux (and other Unix) ELF files: executables, shared objects, relocatable objects and core dumps. It handles 32 and 64 bit files in either byte order.

- **Header**: class, byte order, OS/ABI, type, machine, entry point, interpreter, needed libraries, `SONAME`, `RUNPATH` and build ID
- **Program headers**, with the sections in each segment, and **sections**
- **Symbols** (`.symtab` and `.dynsym`), the **dynamic** section, **relocations** (REL, RELA and packed RELR) and **notes**
- **Disassembly** (x86, x64 and ARM64) of functions, code sections, executable segments, init/fini functions and the entry point, with symbol names. Go To accepts addresses and file offsets.
- **C++ names demangled** (Itanium ABI, as used by GCC and Clang) in symbols, relocations, disassembly and Search All
- **DWARF** debug information (versions 2 to 5, including zlib-compressed sections): compile units and functions. A separate debug file is found by `.gnu_debuglink` or the build ID, either next to the file, in its `.debug` directory, or in `/usr/lib/debug` of a WSL distribution.
- **Strings** (ASCII and UTF-16) with their sections and addresses

> [!TIP]
> Files inside WSL distributions can be opened directly through `\\wsl.localhost\<distro>\...`.

## COFF object files

![A COFF object file](images/coff-object.png)

Object files (`.obj`), regular and `/bigobj`, show the following:

- The header, the **linker directives** (`/DEFAULTLIB`, `/FAILIFMISMATCH`, `/include`, `/alternatename`...), sections, symbols, relocations and line numbers
- **CodeView debug information** (`/Z7`, `/Zi`): symbols, source lines and files, and types (or the PDB that has them)

## Static libraries

![A static library](images/library.png)

Static libraries (`.lib`, `.a`) show their members, the linker members' symbol index, and the records of import libraries. Opening an object member shows everything an object file has.

Static libraries are also the input for **Tools > Add Library Signatures**, which teaches Total PE to name their functions in executables that were linked with them. See [Code Analysis](code-analysis.md#library-signatures).
