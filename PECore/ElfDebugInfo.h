#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

class ElfFile;

// The debug information of an ELF file: its DWARF (the compile units, the functions with their parameters and variables on
// the stack, the types, the global variables), and where the debug information is
// when it is in a separate file (.gnu_debuglink, the build ID). DWARF 2 to 5; sections compressed with zlib (SHF_COMPRESSED,
// and the older .zdebug_ sections).

struct DwarfSection {
	std::string Name;
	uint64_t Size{};				// in the file
	uint64_t UncompressedSize{};	// the same as Size if it is not compressed
	std::wstring Compression;		// "zlib", or empty
};

struct DwarfUnit {
	uint64_t Offset{};				// in .debug_info
	uint16_t Version{};
	uint8_t UnitType{};				// DW_UT_compile, DW_UT_partial... (1 for DWARF before 5)
	uint8_t AddressSize{};
	std::string Name, Producer, CompDir;
	uint32_t Language{};
	uint64_t LowPc{}, HighPc{};
	bool HasRange{ false };
	uint32_t Functions{};
};

// A type of the DWARF. Types refer to each other by their ids: an index in DwarfInfo::Types plus 1 (0 is void). A const,
// volatile or restrict type is the type it qualifies; a reference is a pointer.
enum class DwarfTypeKind : uint8_t {
	Unknown,	// bytes of a size (a pointer to a member, a type of a type unit...)
	Void,
	Integer,
	Boolean,
	Char,
	Float,
	Pointer,
	Array,
	Struct,
	Union,
	Enum,
	Typedef,
	Function,
};

struct DwarfType {
	struct Field {
		std::string Name;
		uint32_t Offset{};			// in bytes (of a bit field: of the first byte it is in)
		uint32_t Type{};
		uint32_t Bits{};			// of a bit field: its size in bits (0: not a bit field)
		uint32_t BitPosition{};		// of a bit field: its first bit, from the least significant of the byte at Offset
	};
	DwarfTypeKind Kind{ DwarfTypeKind::Unknown };
	bool Signed{ true };			// of an integer, a char or an enum
	bool Variadic{ false };			// of a function
	bool Declaration{ false };		// a struct, union or enum that is declared only (its definition is another type, if any)
	uint32_t Size{};				// in bytes (0 if it is not known: a pointer's is the address size of its unit)
	uint32_t Target{};				// what a pointer points to, an array's element, what a typedef names, a function's result
	uint32_t Count{};				// the elements of an array (of its first dimension; the others are arrays of the element)
	std::string Name;
	std::vector<Field> Fields;		// of a struct or union
	std::vector<std::pair<std::string, uint64_t>> Values;	// of an enum
	std::vector<uint32_t> Parameters;	// of a function
};

// A parameter or a local variable of a function, and where it is: on the stack (at an offset from the CFA, the stack
// pointer before the call that entered the function), in registers (of optimized code: in which at which addresses), or
// somewhere else (not known here: a value that is computed, pieces...)
struct DwarfVariable {
	struct Range {
		uint64_t Begin{}, End{};	// [Begin, End): from the instruction after the one that puts it there
		uint16_t Register{};		// its DWARF number (of x64: 0 RAX, 1 RDX, 2 RCX, 3 RBX, 4 RSI, 5 RDI...)
	};
	std::string Name;
	uint32_t Type{};
	bool OnStack{ false };
	int64_t CfaOffset{};
	bool Artificial{ false };		// made by the compiler ("this")
	std::vector<Range> InRegisters;
};

struct DwarfFunction {
	std::string Name;				// as it is in the source ("run"); the linkage name is the symbol ("_ZN6Widget3runEv")
	std::string LinkageName;
	uint64_t LowPc{}, HighPc{};
	uint32_t Unit{};				// index in Units
	bool External{ false };
	uint32_t Line{};				// of the declaration, 0 if unknown
	uint32_t Type{};				// its prototype: a function type; 0 if the DWARF has no types of it
	std::vector<DwarfVariable> Parameters;
	std::vector<DwarfVariable> Locals;	// of its blocks too (not of the functions inlined in it)
};

// A variable at an address: a global, a static member, a static variable of a function
struct DwarfGlobal {
	std::string Name;
	uint64_t Address{};
	uint32_t Type{};
};

struct DwarfInfo {
	std::vector<DwarfSection> Sections;
	std::vector<DwarfUnit> Units;
	std::vector<DwarfFunction> Functions;	// the ones with code (a low PC), by address
	std::vector<DwarfType> Types;			// by id - 1
	std::vector<DwarfGlobal> Globals;
	std::vector<std::wstring> Problems;

	bool Empty() const { return Units.empty(); }
	DwarfType const* TypeOf(uint32_t id) const { return id && id <= Types.size() ? &Types[id - 1] : nullptr; }
	// the function whose code is at an address (its low PC), or null
	DwarfFunction const* FunctionAt(uint64_t address) const;
	// a struct, union, enum or typedef by its name (a definition rather than a declaration); 0 if there is none
	uint32_t TypeByName(std::string const& name) const;
	static std::wstring LanguageName(uint32_t language);
	static std::wstring UnitTypeName(uint8_t type);
};

// The DWARF of an ELF file (not of a separate debug file)
DwarfInfo ReadDwarf(ElfFile const& elf);

struct ElfDebugLink {
	std::string File;		// the name of the debug file
	uint32_t Crc{};			// CRC-32 of the debug file
	bool Present{ false };
};

ElfDebugLink ReadDebugLink(ElfFile const& elf);

// Where the separate debug file may be: next to the file, in its .debug directory and, for a file in a WSL distribution
// (\\wsl.localhost\<distro>\...), in /usr/lib/debug by the build ID and by the path
std::vector<std::wstring> DebugFileCandidates(std::wstring const& path, ElfDebugLink const& link, std::string const& buildId);

uint32_t Crc32(std::span<const std::byte> data);

// The debug information of a file: in the file, or in the separate debug file if one is found (that matches: the CRC of
// .gnu_debuglink, or the build ID)
struct ElfDebugInfo {
	ElfDebugLink Link;
	std::wstring DebugFile;			// the separate debug file that the DWARF comes from; empty if it is in the file or nowhere
	std::vector<std::wstring> Searched;	// where the debug file was looked for, when it was not found
	DwarfInfo Dwarf;
};

ElfDebugInfo LoadElfDebugInfo(ElfFile const& elf);
