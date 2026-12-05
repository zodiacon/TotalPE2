#pragma once

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

//
// Functions of an executable image as C, by Ghidra's decompiler. Nothing of Ghidra is visible here.
//
// The image is read through a callback (virtual addresses), so the caller decides how it is mapped. Names of functions
// that are known (exports, symbols) can be given before decompiling: calls to them are shown by name. Types, the
// prototypes of functions and global variables come from the caller as well (from symbols), described by the caller's
// ids through callbacks: the decompiler asks for what it uses, when it uses it.
// Not thread safe: one decompiler is used by one thread at a time.
//
class GhidraDecompiler {
public:
	// Fills 'buffer' with 'size' bytes at a virtual address; false if the image has no data there
	using ReadMemory = std::function<bool(uint64_t address, uint8_t* buffer, size_t size)>;

	enum class TypeKind {
		Unknown,	// bytes of a size
		Void,
		Integer,
		Boolean,
		Char,		// a character of its size (char, wchar_t...)
		Float,
		Pointer,
		Array,
		Struct,
		Union,
		Enum,
		Typedef,
		Function,
	};

	// A type as the caller describes it. Types refer to each other by the caller's ids (any number but 0, which is
	// "no type": void), so that types that point to each other (a list's node) can be described.
	struct Type {
		struct Field {
			std::string Name;
			uint32_t Offset;		// in bytes (of a bit field: of the integer it is in)
			uint32_t Type;
			uint32_t Bits{ 0 };		// of a bit field: its size in bits (0: not a bit field)
			uint32_t BitPosition{ 0 };	// of a bit field: its first bit, from the least significant of the integer at the offset
		};
		TypeKind Kind{ TypeKind::Unknown };
		std::string Name;			// of a struct, union, enum or typedef (empty: one is made up)
		uint32_t Size{ 0 };			// in bytes
		bool Signed{ true };		// of an integer or an enum
		uint32_t Target{ 0 };		// what a pointer points to, the element of an array, what a typedef names, the return type of a function
		uint32_t Count{ 0 };		// the elements of an array
		std::vector<Field> Fields;	// of a struct or union
		std::vector<std::pair<std::string, uint64_t>> Values;	// of an enum
		bool Exact{ false };		// an enum whose values are not flags: a value is shown by name only if one has it (an
									// HRESULT is not the | of others)
		std::vector<uint32_t> Parameters;	// of a function (an object pointer, "this", first)
		bool Member{ false };		// a member function: its first parameter is the object pointer (which comes before the
									// pointer to where a structure it returns goes)
		bool Variadic{ false };		// a function with "..." after its parameters
	};
	// Describes the type of an id; false if there is none
	using TypeSource = std::function<bool(uint32_t id, Type& type)>;
	// The prototype of the function at an address: the id of its type (a function) and the names of its parameters;
	// false if it is not known
	using PrototypeSource = std::function<bool(uint64_t address, uint32_t& type, std::vector<std::string>& parameterNames)>;
	// The name of the function at an address (a C identifier, or a qualified C++ name); empty if it has none
	using NameSource = std::function<std::string(uint64_t address)>;
	// The declaration of a library function at an address, as C or C++ declares it ("void * __cdecl memset(void * Dst, int
	// Val, size_t Size)", what a decorated C++ name is undecorated to), or the name of a C function of the libraries whose
	// prototypes the decompiler has (LibraryPrototypes.h: "memset", "_memset" of x86); empty if it is neither. It is used
	// when the source of prototypes has none.
	using DeclarationSource = std::function<std::string(uint64_t address)>;
	// A local variable of a function: its name, the id of its type and where it is. On the stack: its offset from the stack
	// pointer as it is when the function is entered (on x86 and x64 the return address is at 0, the parameters on the stack
	// after it). In a register (optimized code): the register (as the decompiler names it: "RBX", "EDI") and the ranges of
	// addresses where the variable is in it ([begin, end), each from the instruction after the one that sets it, or from the
	// entry). The same name more than once (in other registers, or on the stack too) is the same variable. A type of 0 is an
	// int (of 4 bytes: one the caller knows of without the symbols).
	struct Local {
		std::string Name;
		uint32_t Type;
		int64_t Offset;
		std::string Register;
		std::vector<std::pair<uint64_t, uint64_t>> Ranges;
		// its values are small (0 to 255), though it has 4 bytes: a store of its low byte is a store of it ("x = 1;", not
		// "x = CONCAT31(x._1_3_,1);")
		bool Small{ false };
		// its ranges start where it is bound (at a statement: DWARF's), not after the instruction that puts it in the register:
		// that is looked for before (a few instructions back; a call, of the register it returns in)
		bool Approximate{ false };
	};
	// The local variables of the function at an address, given the addresses of its instructions (where the places of those
	// in registers are asked about); false if they are not known
	using LocalSource = std::function<bool(uint64_t address, std::vector<uint64_t> const& instructions, std::vector<Local>& locals)>;
	// A type of the symbols by its name (a struct, union, enum or typedef): its id, 0 if there is none
	using TypeNameSource = std::function<uint32_t(std::string const& name)>;

	// A variable of a decompiled function as it is shown: its name, its type (as C) and its size, and what identifies it to
	// the decompiler, the same each time the function is decompiled (so that the user can name and type it):
	//   "param:N"            a parameter (from 0)
	//   "stack:N"            on the stack, at an offset from the stack pointer as it is when the function is entered
	//   "reg:NAME@ADDRESS"   in a register, from where it is first used
	//   "hash:HASH@ADDRESS"  a value that has no storage of its own, by the operations around it
	//   "global:ADDRESS"     a global variable
	struct Variable {
		std::string Name;
		std::string Type;
		std::string Key;
		uint32_t Size{ 0 };
	};
	using Variables = std::vector<Variable>;
	// What the user made of a variable (by its key): its name, and its type as C ("int", "char *", "MY_STRUCT *",
	// "BYTE[16]"), which replaces the decompiler's only if it is Retyped
	struct VariableChange {
		std::string Key;
		std::string Name;
		std::string Type;
		bool Retyped{ false };
	};
	// The changes to the variables of the function at an address (asked each time it is decompiled); false if there are none
	using ChangeSource = std::function<bool(uint64_t address, std::vector<VariableChange>& changes)>;
	// The user's comments, by the addresses of the instructions they are on (asked each time a function is decompiled: those in
	// its code are shown before the statements made from their instructions)
	using CommentSource = std::function<void(std::vector<std::pair<uint64_t, std::string>>& comments)>;
	// A block of the code (a __try, a C++ try): the lines made from the instructions of its ranges are shown in it, between
	// 'Open' and the lines of 'Close' (a tab at the start of one: a level of indentation more). When those lines are not
	// whole statements of their own, comments mark where it begins and ends. 'Links': the functions the lines name (they
	// are given those names, if they have none).
	struct Block {
		std::vector<std::pair<uint64_t, uint64_t>> Ranges;	// [begin, end)
		std::string Open;
		std::vector<std::string> Close;
		std::vector<std::pair<std::string, uint64_t>> Links;
		// Code shown in it (a handler's): after the line 'Line' of 'Close', the statements of the function at 'Address'. What
		// cannot be decompiled is not shown.
		// The handler's second parameter is the establisher frame of the function the block is in (its stack pointer after
		// its prologue, 'FrameSize' below the one at its entry): 'Frame' has the variables of that function there, by their
		// offsets from it (and the other variables of the function on the stack, as the decompiler names them, are there too).
		// Of x86 code: the handler has the frame in a register ('FrameRegister': "EBP", the function's), and the offsets
		// are from what it points to (those below it, negative).
		struct Body {
			size_t Line;
			uint64_t Address;
			std::vector<Local> Frame;
			uint32_t FrameSize{ 0 };
			std::string FrameRegister;
		};
		std::vector<Body> Bodies;
		// Its ranges may go on after its code (a C++ try: the compiler keeps the state of the code only where it may throw,
		// at calls): when its lines are not whole statements, the most from its first that are is shown in it
		bool Approximate{ false };
	};
	// the blocks of the function at an address (asked each time it is decompiled), inner ones first
	using BlockSource = std::function<void(uint64_t address, std::vector<Block>& blocks)>;
	// Of a handler (a funclet) decompiled by itself, the variables of the function it is a handler of, in its establisher
	// frame (see Block::Body), the function's name, and the register it has the frame in (empty: its second parameter);
	// false if it is not one
	using FrameSource = std::function<bool(uint64_t address, std::vector<Local>& frame, std::string& function, std::string& reg)>;

	// Once per process: the folder of the language definitions (.ldefs, .sla, .pspec, .cspec), in it or in its
	// subfolders (one per processor). Its path must be ASCII. False (with the reason) if it is not, or if the folder has
	// no definitions (.ldefs).
	static bool Initialize(std::wstring const& languagesFolder, std::string& error);

	// 'target': the language and compiler, for example "x86:LE:64:default:windows"
	GhidraDecompiler(std::string const& target, ReadMemory read);
	~GhidraDecompiler();

	// The decompiler is made on first use; false (with the reason) if it cannot be
	bool Open(std::string& error);
	// a function at an address gets a name (a C identifier, or a qualified C++ name)
	void AddFunction(uint64_t address, std::string const& name);
	// Memory that does not change (constant data, code): what is read there is known, and a pointer into it at a string is
	// shown as the string
	void AddReadOnly(uint64_t address, uint64_t size);
	// A section of the image: a global variable there that has no name is named for it and its address ("data_140005000"
	// of ".data"; without a section, "Ram0000000140005000", as the decompiler names the memory)
	void AddSection(uint64_t address, uint64_t size, std::string const& name);
	// Imports: a call through the pointer at 'slot' (an entry of the import address table) is a call of the function
	// 'name', which is outside the image. Each such function gets an address in an area that the image does not use,
	// which is set first. 'module' (the DLL, as it is to be shown) is told of a function that only jumps to the import.
	void SetExternalArea(uint64_t address);
	// (the address the import is given, which the source of prototypes is asked for; 0 if it was not taken)
	uint64_t AddImport(uint64_t slot, std::string const& name, std::string const& module = {});

	// Types, prototypes, names and local variables (set before decompiling). The name and prototype of the decompiled function, and
	// those of the functions it calls, are asked for when it is decompiled: a large program's symbols are not all given
	// ahead.
	void SetTypeSource(TypeSource source);
	void SetPrototypeSource(PrototypeSource source);
	void SetDeclarationSource(DeclarationSource source);
	void SetNameSource(NameSource source);
	void SetLocalSource(LocalSource source);
	void SetTypeNameSource(TypeNameSource source);
	void SetChangeSource(ChangeSource source);
	void SetCommentSource(CommentSource source);
	void SetBlockSource(BlockSource source);
	void SetFrameSource(FrameSource source);
	// The user's name of a function (in the place of the one it has, wherever it is shown), and of a global variable (its
	// key is "global:ADDRESS"), with its type. What cannot be done is said in the code of the next function decompiled.
	void RenameFunction(uint64_t address, std::string const& name);
	void ChangeGlobal(uint64_t address, VariableChange const& change);
	// a global variable: its name and the id of its type
	// (type 0: bytes of a pointer's size: a name for what is there, a vtable, say)
	void AddGlobal(uint64_t address, std::string const& name, uint32_t type);
	// A class the program has (of its run-time type information, without symbols): a structure of its name whose first field
	// ("vftable") points to a structure of its virtual functions (pointers to code, by the names given)
	void AddClass(std::string const& name, std::vector<std::string> const& virtualFunctions);
	// The class (one of AddClass) a function is a virtual function of: its first parameter is "this", a pointer to it; false
	// if it is none
	using ClassSource = std::function<bool(uint64_t address, std::string& className)>;
	void SetClassSource(ClassSource source);
	// An interface's IID at an address (a global): a variable on the stack whose address is passed to a function right after
	// it ("CoCreateInstance(&CLSID_X, 0, 1, &IID_IFoo, &p)", "p->QueryInterface(&IID_IFoo, &q)") is a pointer to the
	// interface (of the type of its name: "IFoo"), named for it ("pFoo"), unless the user changed the variable
	void AddInterfaceGuid(uint64_t address, std::string const& interfaceType);
	// A kernel driver: the structures of the kernel it uses (DRIVER_OBJECT, DEVICE_OBJECT, IRP, IO_STACK_LOCATION,
	// IO_STATUS_BLOCK, as far as drivers use them) and its routines: those that set up its DRIVER_OBJECT (the entry point,
	// DriverEntry) are NTSTATUS (DRIVER_OBJECT *DriverObject, UNICODE_STRING *RegistryPath), its unload routine
	// void (DRIVER_OBJECT *DriverObject), its dispatch routines (of MajorFunction) NTSTATUS (DEVICE_OBJECT *DeviceObject,
	// IRP *Irp), its DriverStartIo the same but void. An index of MajorFunction is shown by its name
	// (MajorFunction[IRP_MJ_CREATE]).
	// (and a minifilter's callbacks, of the filter manager's prototypes)
	struct DriverRoutines {
		std::vector<uint64_t> Entries, Unload, Dispatch, StartIo, AddDevice;
		std::vector<uint64_t> PreOperation, PostOperation, FilterUnload, InstanceSetup, InstanceQueryTeardown, InstanceTeardown;
	};
	void AddDriver(DriverRoutines const& routines);
	// A note of a constant (of a driver's control code: its CTL_CODE): a line that compares with it or has a case of it ends
	// with it as a comment
	void AddConstantNote(uint64_t value, std::string const& note);
	// A driver of the framework (KMDF): the global that WdfVersionBind sets to the framework's table of functions
	// (WdfFunctions_NNNNN; before KMDF 1.15, an 'array' of them in the image: WdfFunctions), how many it has, and the global
	// it sets to the driver's WDF_DRIVER_GLOBALS (WdfDriverGlobals; 0 if it is not known).
	// A call through the table is a call of the framework's function, of its prototype, shown as the driver's source has it
	// ("WdfDriverCreate(DriverObject, RegistryPath, ...)", without the globals); the structures with callbacks it is given
	// (WDF_DRIVER_CONFIG, WDF_IO_QUEUE_CONFIG...) are known. (After AddDriver: its types are the kernel's.)
	void AddFramework(uint64_t table, uint32_t count, uint64_t globals, bool array = false);
	// The callbacks a function gives the framework (after AddFramework): the functions it puts in the callbacks of those
	// structures that it passes to the framework, by the names of their fields ("EvtDriverDeviceAdd", "EvtIoDeviceControl"),
	// and those it passes as callbacks, by the names of the parameters ("EvtIoInCallerContext"); 'Type' is the callback's
	// type ("PFN_WDF_DRIVER_DEVICE_ADD"), 'Function' the framework's function it is given to ("WdfDriverCreate"). 'globals' (if
	// given, and 0) gets the global it passes the framework's functions first: WdfDriverGlobals.
	struct FrameworkCallback {
		std::string Name, Type, Function;
		uint64_t Address;
	};
	bool FrameworkCallbacks(uint64_t function, std::vector<FrameworkCallback>& callbacks, std::string& error, uint64_t* globals = nullptr);
	// a callback of the driver, of a type (FrameworkCallback::Type): it gets the callback's prototype
	void AddFrameworkCallback(uint64_t address, std::string const& type);
	// the name of the framework's function at an index of its table ("WdfDriverCreate"); empty if there is none
	static std::string FrameworkFunction(uint32_t index);
	// The prototype a declaration (as DeclarationSource gives it) makes, as C writes it ("void * __cdecl memset(void * Dst,
	// int Val, size_t Size)"); empty, with the reason, if it makes none
	std::string DeclaredPrototype(std::string const& declaration, std::string& error);

	// The function at an address as C; 'name' is used if the function has none yet. 'functions' (if given) gets the
	// functions the code refers to (the function itself and those it calls), by the names it shows, and their addresses.
	// 'lines' (if given) gets, for each line of the code, the addresses of the instructions it was made from (none for
	// a line of declarations or braces). 'variables' (if given) gets the variables it shows.
	using FunctionRefs = std::vector<std::pair<std::string, uint64_t>>;
	using LineAddresses = std::vector<std::vector<uint64_t>>;
	bool Decompile(uint64_t address, std::string const& name, std::string& code, std::string& error, FunctionRefs* functions = nullptr,
		LineAddresses* lines = nullptr, Variables* variables = nullptr);

	// What a function stores through its first parameter, at offsets from it: constants (the addresses of functions...),
	// and those the functions it passes the parameter to store (to a depth). What a driver's entry point sets in its
	// DRIVER_OBJECT: its dispatch routines (MajorFunction[...]), its unload routine. A store at an index (a loop that sets
	// every entry of an array) has the offset of the array, and is Indexed.
	struct ParameterStore {
		int64_t Offset;
		uint64_t Value;
		bool Indexed{ false };
		uint64_t Function;		// where it is
		int64_t Through{ -1 };	// a store through a pointer the object has at this offset (DriverObject->DriverExtension):
								// Offset is in what it points to
	};
	bool ParameterStores(uint64_t address, int depth, std::vector<ParameterStore>& stores, std::string& error);

	// What a function passes to its calls of a function (by name: "FltRegisterFilter"), as an argument (from 1): a constant
	// (the address of a structure), or the address of a structure on its stack, whose fields it sets before (the constants
	// they are given, by their offsets in it, and their sizes; those near it too: what it points to on the stack). A field
	// given an address on the stack (OnStack) has it as an offset from the structure.
	struct CallArgument {
		bool Constant{ false };
		uint64_t Value{};
		struct Field {
			int64_t Offset;
			uint32_t Size;
			uint64_t Value;
			bool OnStack{ false };
		};
		std::vector<Field> Fields;
	};
	bool CallArguments(uint64_t function, std::string const& callee, int argument, std::vector<CallArgument>& arguments, std::string& error);

private:
	std::vector<std::string> BodyOf(uint64_t address);
	struct Impl;
	std::unique_ptr<Impl> m_Impl;
};
