#include "GhidraDecompiler.h"
#include "WdfTables.h"
#include "LibraryPrototypes.h"

#include "libdecomp.hh"
#include "sleigh_arch.hh"
#include "loadimage.hh"
#include "funcdata.hh"
#include "database.hh"
#include "printlanguage.hh"
#include "printc.hh"
#include "marshal.hh"
#include "xml.hh"

#include <algorithm>
#include <filesystem>
#include <map>
#include <regex>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace ghidra;

namespace {
	// The image as the decompiler reads it: bytes at virtual addresses, from the caller
	class CallbackLoadImage : public LoadImage {
	public:
		CallbackLoadImage(std::string const& target, GhidraDecompiler::ReadMemory read)
			: LoadImage("image"), m_Target(target), m_Read(std::move(read)) {}

		void loadFill(uint1* ptr, int4 size, const Address& addr) override {
			if (!m_Read(addr.getOffset(), ptr, (size_t)size)) {
				std::ostringstream s;
				addr.printRaw(s);
				throw DataUnavailError("No data at " + s.str());
			}
		}
		std::string getArchType() const override {
			return m_Target;
		}
		void adjustVma(long) override {}

	private:
		std::string m_Target;
		GhidraDecompiler::ReadMemory m_Read;
	};

	// A SLEIGH architecture whose image is read through the callback
	class CallbackArchitecture : public SleighArchitecture {
	public:
		CallbackArchitecture(std::string const& target, GhidraDecompiler::ReadMemory read, std::ostream* errors)
			: SleighArchitecture("image", target, errors), m_Read(std::move(read)), m_Target(target) {}

	protected:
		void buildLoader(DocumentStorage& store) override {
			collectSpecFiles(*errorstream);
			loader = new CallbackLoadImage(m_Target, m_Read);
		}

		// The basic types by the names C uses (as Ghidra's own user interface names them), not the library's
		// "int4" and "xunknown8". The first of a size and kind is the one the decompiler uses for it.
		void buildCoreTypes(DocumentStorage&) override {
			types->setCoreType("void", 1, TYPE_VOID, false);
			types->setCoreType("bool", 1, TYPE_BOOL, false);
			types->setCoreType("uchar", 1, TYPE_UINT, false);
			types->setCoreType("ushort", 2, TYPE_UINT, false);
			types->setCoreType("uint", 4, TYPE_UINT, false);
			types->setCoreType("ulonglong", 8, TYPE_UINT, false);
			types->setCoreType("char", 1, TYPE_INT, true);
			types->setCoreType("short", 2, TYPE_INT, false);
			types->setCoreType("int", 4, TYPE_INT, false);
			types->setCoreType("longlong", 8, TYPE_INT, false);
			types->setCoreType("float", 4, TYPE_FLOAT, false);
			types->setCoreType("double", 8, TYPE_FLOAT, false);
			types->setCoreType("float10", 10, TYPE_FLOAT, false);
			types->setCoreType("float16", 16, TYPE_FLOAT, false);
			// bytes of a size whose type is not known (Ghidra's "undefined")
			types->setCoreType("undef", 1, TYPE_UNKNOWN, false);
			types->setCoreType("undef2", 2, TYPE_UNKNOWN, false);
			types->setCoreType("undef4", 4, TYPE_UNKNOWN, false);
			types->setCoreType("undef8", 8, TYPE_UNKNOWN, false);
			types->setCoreType("code", 1, TYPE_CODE, false);
			types->setCoreType("wchar_t", 2, TYPE_INT, true);
			types->setCoreType("wchar32", 4, TYPE_INT, true);
			types->cacheCoreTypes();
		}

	private:
		GhidraDecompiler::ReadMemory m_Read;
		std::string m_Target;
	};

	// The C printer, with strings: a constant that is not known to point to characters (a pointer-sized integer, or a
	// pointer to anything), but points into read-only memory at a string, is printed as the string. Ghidra does that for
	// pointers to characters only (its own analysis types the strings of a program first).
	class StringPrintC : public PrintC {
	public:
		using PrintC::PrintC;
		// the enums whose values are not flags (see GhidraDecompiler::Type::Exact)
		std::unordered_set<Datatype const*> ExactEnums;

	protected:
		void pushConstant(uintb val, const Datatype* ct, tagtype tag, const Varnode* vn, const PcodeOp* op, uint4 displayFormat) override {
			// a value of such an enum: by its name, or as a number (not as the | of names that it happens to be)
			if (ct->isEnumType() && ExactEnums.count(ct)) {
				TypeEnum::Representation rep;
				static_cast<TypeEnum const*>(ct)->getMatches(val, rep);
				if (rep.matchname.size() == 1 && !rep.complement && rep.shiftAmount == 0)
					pushAtom(Atom(rep.matchname[0], tag, EmitMarkup::const_color, op, vn, val));
				else
					push_integer(val, ct->getSize(), ct->getMetatype() == TYPE_INT, tag, vn, op, displayFormat);
				return;
			}
			if (val != 0 && LooksLikePointer(ct)) {
				Datatype* charType = nullptr;
				Address addr;
				if (FindString(val, op, addr, charType)) {
					std::ostringstream str;
					if (printCharacterConstant(str, addr, charType)) {
						pushAtom(Atom(str.str(), vartoken, EmitMarkup::const_color, op, vn));
						return;
					}
				}
			}
			PrintC::pushConstant(val, ct, tag, vn, op, displayFormat);
		}

	private:
		bool LooksLikePointer(const Datatype* ct) const {
			auto size = glb->getDefaultDataSpace()->getAddrSize();
			switch (ct->getMetatype()) {
				case TYPE_UNKNOWN: case TYPE_INT: case TYPE_UINT:
					return ct->getSize() == size;
				case TYPE_PTR:
				{
					auto to = static_cast<const TypePointer*>(ct)->getPtrTo()->getMetatype();
					return to == TYPE_UNKNOWN || to == TYPE_VOID;
				}
				default:
					return false;
			}
		}

		// A string of at least a few printable characters (UTF-16 or 8 bit), terminated, in read-only memory
		bool FindString(uintb val, const PcodeOp* op, Address& addr, Datatype*& charType) const {
			auto space = glb->getDefaultDataSpace();
			uintb encoding;
			addr = glb->resolveConstant(space, val, space->getAddrSize(), op ? op->getAddr() : Address(), encoding);
			if (addr.isInvalid() || !glb->symboltab->getGlobalScope()->isReadOnly(addr, 1, Address()))
				return false;
			uint1 bytes[512];
			int4 size = 0;
			try {
				// as much as there is, up to the buffer's size
				for (int4 chunk = 64; size < (int4)sizeof(bytes); size += chunk)
					glb->loader->loadFill(bytes + size, chunk, addr + size);
			}
			catch (DataUnavailError const&) {
			}
			bool wide = size >= 4 && bytes[0] != 0 && bytes[1] == 0;
			int count = 0;
			bool terminated = false;
			for (int4 i = 0; i + (wide ? 1 : 0) < size; i += wide ? 2 : 1) {
				unsigned ch = wide ? bytes[i] | (bytes[i + 1] << 8) : bytes[i];
				if (ch == 0) {
					terminated = true;
					break;
				}
				bool printable = ch == '\t' || ch == '\r' || ch == '\n' || (ch >= 0x20 && ch < 0x7F) ||
					(wide && ch >= 0xA0 && (ch < 0xD800 || ch > 0xDFFF) && ch < 0xFFFE);
				if (!printable)
					return false;
				count++;
			}
			if (!terminated || count < 3)
				return false;
			charType = wide ? glb->types->findByName("wchar_t") : glb->types->getBase(1, TYPE_INT);
			return charType != nullptr;
		}
	};

	bool s_Initialized = false;

	// The scope of a name and the name in it. A qualified C++ name ("ns::C::F") is taken whole, in the global scope: it is
	// printed as it is, and a scope of its own (one per namespace or class) would have to own the addresses of its symbols,
	// which the global scope does.
	Scope* ScopeOf(Architecture* arch, std::string const& name, std::string& basename) {
		basename = name;
		return arch->symboltab->getGlobalScope();
	}

	// A name the caller did not give (an unnamed struct, union or enum): one made up from the id
	std::string NameOr(std::string const& name, char const* kind, uint32_t id) {
		if (!name.empty() && name[0] != '<' && name.find("<unnamed") == std::string::npos && name.find("__unnamed") == std::string::npos)
			return name;
		return std::string(kind) + "_" + std::to_string(id);
	}
}

struct GhidraDecompiler::Impl {
	std::string Target;
	ReadMemory Read;
	std::ostringstream Messages;	// what the decompiler says (warnings)
	std::unique_ptr<CallbackArchitecture> Arch;
	uint64_t NextExternal{ 0 };		// where the next import goes (0: no area for them)
	std::unordered_map<uint64_t, std::string> ImportModules;	// the DLL of each import, by its address in the area
	std::unordered_map<uint64_t, std::string> Thunks;	// what is said of a thunk, by its address (once it is known to be one)

	TypeSource Types;
	PrototypeSource Prototypes;
	DeclarationSource Declarations;
	NameSource Names;
	LocalSource Locals;
	TypeNameSource TypeNames;
	ChangeSource Changes;
	CommentSource Comments;
	BlockSource Blocks;
	// (the code of a handler decompiled in a block's: its blocks not shown)
	bool Nested{ false };
	// (and the variables of the function the block is in, in the establisher frame its handler is given, by their offsets
	// from it, those first that are placed first)
	struct FrameVariable {
		std::string Name;
		int64_t Offset;
		Datatype* Type;
	};
	std::vector<FrameVariable> const* Frame{ nullptr };
	std::string FrameFunction;		// (the name of that function)
	std::string FrameRegister;		// (where the handler has the frame: its second parameter if none)
	FrameSource Frames;
	struct HandlerFrame {
		std::vector<FrameVariable> Variables;
		std::string Function, Register;
	};
	std::unordered_map<uint64_t, HandlerFrame> HandlerFrames;	// (of handlers by themselves)
	std::unordered_map<std::string, std::string> FrameTypes;	// the structures of frames, by name: their fields
	std::vector<FrameVariable> FrameOf(std::vector<Local> const& locals);
	std::unordered_map<uint64_t, std::string> Applied;	// the changes each function was last decompiled with (as text)
	std::string Pending;	// what is to be said in the code of the next function decompiled (a change that could not be made)
	std::unordered_map<uint32_t, Datatype*> Converted;	// the decompiler's types of the caller's ids
	StringPrintC* Printer{ nullptr };
	std::unordered_set<uint64_t> Prototyped;			// the functions whose prototypes were asked for
	std::unordered_set<uint64_t> Localized;				// the functions whose local variables were asked for
	// The variables of the symbols in registers, by function: where their values are made. A value is rarely in the register
	// in the end (an instruction of x86 makes it in a temporary, copies it to the register, and the copy is propagated): a
	// value that an instruction that sets the register in the variable's ranges makes is the variable's; and one that is put
	// in the register by a copy of another register (a call's result kept), that register's value before it.
	struct RegisterLocal {
		std::string Name;
		Datatype* Type;
		std::set<uint64_t> Makes;
		std::map<uint64_t, std::vector<VarnodeData>> Results;
	};
	std::unordered_map<uint64_t, std::vector<RegisterLocal>> RegisterLocals;
	std::unordered_set<uint64_t> RegisterTyped;		// the functions whose variables in registers were given their types
	// the classes (AddClass), by name; the functions whose "this" was given its class
	std::unordered_map<std::string, Datatype*> Classes;
	ClassSource ClassOf;
	std::unordered_set<uint64_t> ThisTyped;
	// the sections, by their ends: their starts and the names of their variables ("data")
	std::map<uint64_t, std::pair<uint64_t, std::string>> Sections;
	// "data_140005000" of "Ram0000000140005000" (empty if it is in no section)
	std::string SectionName(std::string const& ram) const;
	// functions whose first parameter is of a type, by address: the type (pointed to) and the parameter's name
	std::unordered_map<uint64_t, std::pair<Datatype*, std::string>> FirstParameters;
	// a driver's routines, of their kinds, their prototypes once set; the kernel's structures are there; the notes of constants
	enum class DriverRoutine { Entry, Unload, Dispatch, StartIo, AddDevice, PreOperation, PostOperation, FilterUnload, InstanceSetup,
		InstanceQueryTeardown, InstanceTeardown };
	Datatype* CallbackData{ nullptr };
	Datatype* RelatedObjects{ nullptr };
	Datatype* PreStatus{ nullptr };
	Datatype* PostStatus{ nullptr };
	std::unordered_map<uint64_t, DriverRoutine> DriverRoutines;
	std::unordered_set<uint64_t> DriverTyped;
	Datatype* DriverObject{ nullptr };
	Datatype* DeviceObject{ nullptr };
	Datatype* Irp{ nullptr };
	bool Driver{ false };
	std::unordered_map<uint64_t, std::string> ConstantNotes;
	// the text of a driver's code: MajorFunction[IRP_MJ_...], the notes of its constants, the framework's calls
	void DriverText(std::string& code) const;
	// A driver of the framework (KMDF): its table of the framework's functions (the global that points to it), the
	// framework's types by their C names ("WDFDEVICE", "PWDF_DRIVER_CONFIG"), the callbacks' prototypes by their types
	// ("PFN_WDF_DRIVER_DEVICE_ADD"), the callbacks of the structures that have them (by the structures' names: their
	// offsets, names and types), and the driver's callbacks, by address (their types)
	uint64_t WdfTable{ 0 };
	uint32_t WdfCount{ 0 };		// (the functions it has)
	bool WdfArray{ false };		// the table itself is in the image (before 1.15), not a pointer to it
	std::unordered_map<std::string, Datatype*> WdfTypes;
	std::unordered_map<std::string, PrototypePieces> WdfPrototypes;
	struct WdfField {
		int64_t Offset;
		std::string Name, Type;
	};
	std::unordered_map<std::string, std::vector<WdfField>> WdfCallbackFields;
	std::unordered_map<uint64_t, std::string> WdfRoutines;
	// a type of the framework by its C name (one the symbols have is theirs; "X*" a pointer to X)
	Datatype* WdfType(std::string text);
	// the prototype of a function of the framework, or of a callback ("NTSTATUS", "WDFDEVICE Device, ULONG Flags")
	PrototypePieces WdfPrototype(std::string const& result, std::string const& parameters, bool globals, bool fastcall);
	// the index in the table of the function a call calls (its target: what is read from the table at an offset); -1 if
	// it is not one
	int WdfIndex(Varnode* target) const;
	// the IIDs (AddInterfaceGuid), by address; the functions whose variables were given their interfaces
	std::unordered_map<uint64_t, std::string> Interfaces;
	std::unordered_set<uint64_t> InterfaceTyped;
	// the variables on the stack an interface is put in (by their keys, "stack:N"): the interfaces' types
	std::map<std::string, std::string> InterfaceVariables(Funcdata* fd);
	std::unordered_map<uint64_t, std::unordered_set<Symbol*>> StackLocals;	// the symbols of those on the stack, by function
	std::unordered_map<uint64_t, std::vector<std::string>> SmallLocals;		// the names of those that are small (Local::Small)
	// What the user made of them (by function, by their names in the symbols: "pdb:" and the name is their key, which the
	// decompiler's variables they are in, and their types, do not change), and the keys of the decompiler's variables that are
	// theirs in the function decompiled last
	std::unordered_map<uint64_t, std::map<std::string, VariableChange>> RegisterChanges;
	std::unordered_map<Symbol*, std::string> RegisterKeys;
	std::unordered_map<std::string, std::string> Fixups;	// the call fixups of the compiler, by the names of the functions they replace

	Datatype* Unknown(uint32_t size);
	// a field of a struct or union as it is defined: a bit field has bits
	struct Member {
		std::string Name;
		int4 Offset;		// in bytes (of a bit field: of its first byte)
		Datatype* Type;
		int4 Bits{ 0 };		// of a bit field: its size, and its first bit in the byte at the offset
		int4 First{ 0 };
	};
	void DefineFields(Datatype* type, char const* metatype, uint32_t size, int4 alignment, std::vector<Member> const& fields);
	Datatype* DefineEnum(std::string const& name, uint32_t size, bool isSigned, std::vector<std::pair<std::string, uint64_t>> const& values);
	// a named type of a kind that is there already (the symbols describe a type more than once: const and not); a name
	// that a type of another kind has gets the id after it
	Datatype* Existing(std::string& name, type_metatype meta, uint32_t id);
	Datatype* Convert(uint32_t id, int depth = 0);
	// Types are nested deeply (a class with containers of containers): a recursion that goes deeper than this is not a
	// real type (structs and unions end their own recursion, by name)
	static constexpr int MaxDepth = 1000;
	bool ApplyPrototype(Funcdata* fd);
	// The prototype of a library function from its declaration (DeclarationSource), when there is no other: its pieces (of
	// the declaration's calling convention, on x86), and the types of its words ("unsigned __int64", "wchar_t const *",
	// "class std::exception const &"); false (null) if they are not all known
	bool ApplyDeclaration(Funcdata* fd);
	// (noReturn: the declaration has __declspec(noreturn): exit, abort)
	bool DeclarationPieces(std::string const& declaration, PrototypePieces& pieces, std::string& error, bool* noReturn = nullptr);
	Datatype* DeclaredType(std::string const& text, bool result);
	void ApplyLocals(Funcdata* fd);
	std::vector<std::pair<Varnode*, RegisterLocal const*>> RegisterValues(Funcdata* fd) const;
	bool ApplyFixup(Funcdata* fd);
	void ApplyFrame(Funcdata* fd, std::vector<FrameVariable> const& frame, std::string const& function, std::string const& reg = {});

	// the user's changes: types written as C, the changes to the variables of a function, and the variables it shows
	Datatype* NamedType(std::string const& name);
	Datatype* ParseType(std::string const& text, std::string& error);
	static std::string TypeText(Datatype const* type);
	void ApplyChanges(Funcdata* fd, std::vector<VariableChange> const& changes);
	std::string KeyOf(Funcdata* fd, Symbol* sym, Varnode* vn) const;
	void CollectVariables(Funcdata* fd, Variables& variables) const;
};

// Bytes of a size: the core type of the size, or an array of bytes
Datatype* GhidraDecompiler::Impl::Unknown(uint32_t size) {
	auto types = Arch->types;
	if (size == 1 || size == 2 || size == 4 || size == 8)
		return types->getBase((int4)size, TYPE_UNKNOWN);
	return types->getTypeArray(size == 0 ? 1 : (int4)size, types->getBase(1, TYPE_UNKNOWN));
}

// The fields of a struct or union that is defined by name only (a stub). The library sets fields from a description in
// its own format only (as Ghidra sends types): the description is written, and read back.
void GhidraDecompiler::Impl::DefineFields(Datatype* type, char const* metatype, uint32_t size, int4 alignment, std::vector<Member> const& fields) {
	std::ostringstream xml;
	XmlEncode encoder(xml);
	encoder.openElement(ELEM_TYPE);
	encoder.writeString(ATTRIB_NAME, type->getName());
	encoder.writeUnsignedInteger(ATTRIB_ID, type->getId());
	encoder.writeSignedInteger(ATTRIB_SIZE, (int4)size);
	encoder.writeString(ATTRIB_METATYPE, metatype);
	encoder.writeSignedInteger(ATTRIB_ALIGNMENT, alignment);
	for (size_t i = 0; i < fields.size(); i++) {
		auto const& f = fields[i];
		auto& element = f.Bits ? ELEM_BITFIELD : ELEM_FIELD;
		encoder.openElement(element);
		encoder.writeString(ATTRIB_NAME, f.Name);
		encoder.writeSignedInteger(ATTRIB_OFFSET, f.Offset);
		if (f.Bits) {
			encoder.writeSignedInteger(ATTRIB_ID, (int4)i);
			encoder.writeSignedInteger(ATTRIB_SIZE, f.Bits);
			encoder.writeSignedInteger(ATTRIB_FIRST, f.First);
		}
		else if ((int4)i != f.Offset)
			encoder.writeSignedInteger(ATTRIB_ID, (int4)i);
		f.Type->encodeRef(encoder);
		encoder.closeElement(element);
	}
	encoder.closeElement(ELEM_TYPE);

	std::istringstream in(xml.str());
	DocumentStorage store;
	auto doc = store.parseDocument(in);
	XmlDecode decoder(Arch.get(), doc->getRoot());
	Arch->types->decodeType(decoder);
}

// An enumeration of a size (the library makes them of one size only, unless it reads them): written, and read back
Datatype* GhidraDecompiler::Impl::DefineEnum(std::string const& name, uint32_t size, bool isSigned, std::vector<std::pair<std::string, uint64_t>> const& values) {
	std::ostringstream xml;
	XmlEncode encoder(xml);
	encoder.openElement(ELEM_TYPE);
	encoder.writeString(ATTRIB_NAME, name);
	// (the id is the hash of the name, as the library makes it when there is none)
	encoder.writeSignedInteger(ATTRIB_SIZE, (int4)size);
	encoder.writeString(ATTRIB_METATYPE, isSigned ? "enum_int" : "enum_uint");
	uint64_t mask = size >= 8 ? ~0ULL : (1ULL << (size * 8)) - 1;
	std::unordered_set<uint64_t> seen;
	for (auto const& [valueName, value] : values) {
		if (!seen.insert(value & mask).second)
			continue;	// the first name of a value
		encoder.openElement(ELEM_VAL);
		encoder.writeString(ATTRIB_NAME, valueName);
		encoder.writeUnsignedInteger(ATTRIB_VALUE, value & mask);
		encoder.closeElement(ELEM_VAL);
	}
	encoder.closeElement(ELEM_TYPE);

	std::istringstream in(xml.str());
	DocumentStorage store;
	auto doc = store.parseDocument(in);
	XmlDecode decoder(Arch.get(), doc->getRoot());
	return Arch->types->decodeType(decoder);
}

Datatype* GhidraDecompiler::Impl::Existing(std::string& name, type_metatype meta, uint32_t id) {
	auto existing = Arch->types->findByName(name);
	if (!existing)
		return nullptr;
	if (existing->getMetatype() == meta)
		return existing;
	name += "_" + std::to_string(id);
	existing = Arch->types->findByName(name);
	return existing && existing->getMetatype() == meta ? existing : nullptr;
}

// The decompiler's type of one of the caller's (made once). A struct or union is known (by name) before its fields are
// set, so that types that point to each other end.
Datatype* GhidraDecompiler::Impl::Convert(uint32_t id, int depth) {
	auto types = Arch->types;
	if (id == 0)
		return types->getTypeVoid();
	if (auto it = Converted.find(id); it != Converted.end())
		return it->second;
	Type t;
	if (!Types || depth > MaxDepth || !Types(id, t))
		return Unknown(t.Size);		// (not remembered: the same id may come again at a depth that is fine)

	Datatype* result = nullptr;
	try {
		switch (t.Kind) {
			case TypeKind::Void:
				result = types->getTypeVoid();
				break;

			case TypeKind::Integer:
				result = types->getBase(t.Size ? (int4)t.Size : 4, t.Signed ? TYPE_INT : TYPE_UINT);
				break;

			case TypeKind::Boolean:
				result = types->getBase(t.Size ? (int4)t.Size : 1, TYPE_BOOL);
				break;

			case TypeKind::Char:
				result = types->findByName(t.Size == 2 ? "wchar_t" : t.Size == 4 ? "wchar32" : "char");
				if (!result)
					result = types->getBase(t.Size ? (int4)t.Size : 1, TYPE_INT);
				break;

			case TypeKind::Float:
				result = types->getBase(t.Size ? (int4)t.Size : 8, TYPE_FLOAT);
				break;

			case TypeKind::Pointer:
			{
				auto target = Convert(t.Target, depth + 1);
				uint32_t size = t.Size ? t.Size : (uint32_t)Arch->getDefaultDataSpace()->getAddrSize();
				result = types->getTypePointer((int4)size, target, Arch->getDefaultDataSpace()->getWordSize());
				break;
			}

			case TypeKind::Array:
			{
				auto element = Convert(t.Target, depth + 1);
				if (element->getSize() <= 0 || t.Count == 0)
					result = Unknown(t.Size);
				else
					result = types->getTypeArray((int4)t.Count, element);
				break;
			}

			case TypeKind::Struct:
			{
				auto name = NameOr(t.Name, "struct", id);
				if (auto existing = Existing(name, TYPE_STRUCT, id)) {
					result = existing;
					break;
				}
				auto st = types->getTypeStruct(name);
				Converted[id] = st;
				if (st->isIncomplete() && t.Size > 0) {
					// in order, without overlaps (the members of unions without names are flat), inside the struct; bit
					// fields by their bits
					auto firstBit = [](Type::Field const& f) { return f.Offset * 8ULL + (f.Bits ? f.BitPosition : 0); };
					std::vector<Type::Field> sorted = t.Fields;
					std::stable_sort(sorted.begin(), sorted.end(), [&](auto& a, auto& b) { return firstBit(a) < firstBit(b); });
					std::vector<Member> fields;
					int4 alignment = 1;
					uint64_t end = 0;	// in bits
					for (auto const& f : sorted) {
						if (firstBit(f) < end)
							continue;
						auto ft = Convert(f.Type, depth + 1);
						if (ft->getSize() <= 0)
							continue;
						alignment = std::max(alignment, ft->getAlignment());
						if (f.Bits) {
							// of an integer (or a bool or an enum) only
							auto meta = ft->getMetatype();
							if (meta != TYPE_INT && meta != TYPE_UINT && meta != TYPE_BOOL && meta != TYPE_ENUM_INT && meta != TYPE_ENUM_UINT)
								continue;
							auto bit = firstBit(f);
							if ((bit + f.Bits + 7) / 8 > t.Size)
								continue;
							fields.push_back({ f.Name, (int4)(bit / 8), ft, (int4)f.Bits, (int4)(bit % 8) });
							end = bit + f.Bits;
						}
						else {
							if (f.Offset + (uint32_t)ft->getSize() > t.Size)
								continue;
							fields.push_back({ f.Name, (int4)f.Offset, ft });
							end = (f.Offset + (uint64_t)ft->getSize()) * 8;
						}
					}
					DefineFields(st, "struct", t.Size, alignment, fields);
				}
				result = st;
				break;
			}

			case TypeKind::Union:
			{
				auto name = NameOr(t.Name, "union", id);
				if (auto existing = Existing(name, TYPE_UNION, id)) {
					result = existing;
					break;
				}
				auto ut = types->getTypeUnion(name);
				Converted[id] = ut;
				if (ut->isIncomplete() && t.Size > 0) {
					std::vector<Member> fields;
					int4 alignment = 1;
					for (auto const& f : t.Fields) {
						if (f.Bits)
							continue;	// (a union's bit fields are rare: not shown)
						auto ft = Convert(f.Type, depth + 1);
						if (ft->getSize() <= 0 || f.Offset + (uint32_t)ft->getSize() > t.Size)
							continue;
						fields.push_back({ f.Name, (int4)f.Offset, ft });
						alignment = std::max(alignment, ft->getAlignment());
					}
					DefineFields(ut, "union", t.Size, alignment, fields);
				}
				result = ut;
				break;
			}

			case TypeKind::Enum:
			{
				auto name = NameOr(t.Name, "enum", id);
				auto meta = t.Signed ? TYPE_INT : TYPE_UINT;	// an enumeration's metatype is that of its values
				result = Existing(name, meta, id);
				if (!result)
					result = DefineEnum(name, t.Size ? t.Size : 4, t.Signed, t.Values);
				if (result && t.Exact && Printer)
					Printer->ExactEnums.insert(result);
				break;
			}

			case TypeKind::Typedef:
			{
				auto target = Convert(t.Target, depth + 1);
				try {
					result = t.Name.empty() ? target : types->getTypedef(target, t.Name, 0, 0);
				}
				catch (LowlevelError const&) {
					result = target;	// a name that is already another type's
				}
				break;
			}

			case TypeKind::Function:
			{
				PrototypePieces pieces;
				pieces.model = Arch->defaultfp;
				pieces.outtype = Convert(t.Target, depth + 1);
				for (auto parameter : t.Parameters) {
					pieces.intypes.push_back(Convert(parameter, depth + 1));
					pieces.innames.emplace_back();
				}
				pieces.firstVarArgSlot = t.Variadic ? (int4)pieces.intypes.size() : -1;
				result = types->getTypeCode(pieces);
				break;
			}

			default:
				result = Unknown(t.Size);
				break;
		}
	}
	catch (LowlevelError const& e) {
		Messages << "Type " << (t.Name.empty() ? std::to_string(id) : t.Name) << ": " << e.explain << "\n";
		result = nullptr;
	}
	catch (DecoderError const& e) {
		Messages << "Type " << (t.Name.empty() ? std::to_string(id) : t.Name) << ": " << e.explain << "\n";
		result = nullptr;
	}
	if (!result)
		result = Unknown(t.Size);
	Converted[id] = result;
	return result;
}

// The prototype of a function from the caller (once per function): its types and the names of its parameters, locked so
// that the decompiler keeps them. False if there is none (or it was set already).
bool GhidraDecompiler::Impl::ApplyPrototype(Funcdata* fd) {
	auto address = fd->getAddress().getOffset();
	if ((!Prototypes || !Types) && !Declarations)
		return false;
	if (!Prototyped.insert(address).second)
		return false;
	uint32_t typeId = 0;
	std::vector<std::string> names;
	Type t;
	if (!Prototypes || !Types || !Prototypes(address, typeId, names) || !Types(typeId, t) || t.Kind != TypeKind::Function)
		return ApplyDeclaration(fd);	// (a function of a library: of its declaration)
	try {
		PrototypePieces pieces;
		pieces.model = Arch->defaultfp;
		// (a member function's: "this", then where a structure it returns goes, as x64 and x86 pass them)
		if (t.Member)
			if (auto model = Arch->getModel("__thiscall"))
				pieces.model = model;
		pieces.name = fd->getName();
		pieces.outtype = Convert(t.Target);
		for (size_t i = 0; i < t.Parameters.size(); i++) {
			auto type = Convert(t.Parameters[i]);
			if (type->getSize() <= 0)
				return false;	// a parameter of no size: the prototype is not usable
			pieces.intypes.push_back(type);
			pieces.innames.push_back(i < names.size() ? names[i] : std::string());
		}
		pieces.firstVarArgSlot = t.Variadic ? (int4)pieces.intypes.size() : -1;
		auto& proto = fd->getFuncProto();
		proto.setPieces(pieces);
		proto.setInputLock(true);
		proto.setOutputLock(true);
		return true;
	}
	catch (LowlevelError const&) {
		return false;
	}
}

// The local variables of a function from the caller (once per function): symbols of the function's scope, their names and
// types locked, as Ghidra's own symbols from a PDB are. One on the stack that overlaps another (a variable of an inner block
// in the same place as one of another block) is left out.
//
// One in a register is known by where its values are made (see RegisterLocal), which its ranges and the instructions tell:
// the flow of the function is followed ahead of the decompiler, which then uses it.
void GhidraDecompiler::Impl::ApplyLocals(Funcdata* fd) {
	auto address = fd->getAddress().getOffset();
	if (!Locals || !Localized.insert(address).second)
		return;
	auto code = fd->getAddress().getSpace();
	std::vector<uint64_t> instructions;
	try {
		fd->followFlow(Address(code, 0), Address(code, code->getHighest()));
		for (auto it = fd->beginOpAll(); it != fd->endOpAll(); ++it)
			instructions.push_back(it->second->getAddr().getOffset());
		std::sort(instructions.begin(), instructions.end());
		instructions.erase(std::unique(instructions.begin(), instructions.end()), instructions.end());
	}
	catch (LowlevelError const&) {
		// (the decompiler finds it again, and says so)
		Arch->clearAnalysis(fd);
		instructions.clear();
	}
	std::vector<Local> locals;
	if (!Locals(address, instructions, locals))
		return;
	auto stack = Arch->getStackSpace();
	if (!stack)
		return;
	auto scope = fd->getScopeLocal();
	for (auto const& local : locals) {
		if (local.Name.empty() || !local.Register.empty())
			continue;
		try {
			auto type = local.Type ? Convert(local.Type) : Arch->types->getBase(4, TYPE_INT);
			if (type->getSize() <= 0)
				continue;
			Address addr(stack, stack->wrapOffset((uintb)local.Offset));
			std::vector<Symbol*> named;
			scope->findByName(local.Name, named);
			if (!named.empty() || scope->findOverlap(addr, type->getSize()))
				continue;
			auto sym = scope->addSymbol(local.Name, type, addr, Address())->getSymbol();
			scope->setAttribute(sym, Varnode::namelock | Varnode::typelock);
			StackLocals[address].insert(sym);
			if (local.Small)
				SmallLocals[address].push_back(local.Name);
		}
		catch (LowlevelError const&) {
			// one the decompiler does not take: the variable gets a name of its own
		}
	}
	if (instructions.empty())
		return;

	// in registers: the instructions in their ranges that set the register (the one before a range, and those in it but the
	// last, which may set it for the next variable)
	std::map<uint64_t, std::vector<PcodeOp*>> ops;
	for (auto it = fd->beginOpAll(); it != fd->endOpAll(); ++it)
		ops[it->second->getAddr().getOffset()].push_back(it->second);
	std::set<uint64_t> starts;
	auto const& blocks = fd->getBasicBlocks();
	for (int4 i = 0; i < blocks.getSize(); i++)
		if (auto start = blocks.getBlock(i)->getStart(); !start.isInvalid())
			starts.insert(start.getOffset());
	auto setter = [&](uint64_t at, VarnodeData const& place) -> PcodeOp* {
		auto it = ops.find(at);
		if (it != ops.end())
			for (auto op : it->second)
				if (auto out = op->getOut(); out && out->getSpace() == place.space && out->getOffset() < place.offset + place.size &&
					place.offset < out->getOffset() + out->getSize())
					return op;
		return nullptr;
	};
	// a register a call returns a value in; one a call may change
	auto returns = [&](VarnodeData const& reg) {
		return Arch->defaultfp && Arch->defaultfp->possibleOutputParam(Address(reg.space, reg.offset), (int4)reg.size);
	};
	auto changed = [&](VarnodeData const& reg) {
		return !Arch->defaultfp || Arch->defaultfp->hasEffect(Address(reg.space, reg.offset), (int4)reg.size) != EffectRecord::unaffected;
	};
	auto& known = RegisterLocals[address];
	for (auto const& local : locals) {
		if (local.Name.empty() || local.Register.empty() || local.Ranges.empty())
			continue;
		try {
			auto type = Convert(local.Type);
			auto const& reg = Arch->translate->getRegister(local.Register);
			if (type->getSize() <= 0 || (uint4)type->getSize() > reg.size)
				continue;
			RegisterLocal result{ local.Name, type };
			auto add = [&](std::vector<uint64_t>::const_iterator at, bool before) {
				auto op = setter(*at, reg);
				// (approximate ranges: the instruction that sets it before, a call that returns it)
				for (int back = 0; !op && before && local.Approximate && back < 8; back++) {
					auto const& those = ops[*at];
					if (std::any_of(those.begin(), those.end(), [](PcodeOp* other) { return other->isCall(); })) {
						// (what it returns is in the register; or the call changes it: not of the variable)
						if (returns(reg))
							result.Results[*at].push_back(reg);
						if (returns(reg) || changed(reg))
							return;
					}
					if (starts.count(*at) || at == instructions.begin())
						return;
					--at;
					op = setter(*at, reg);
				}
				if (!op)
					return;
				result.Makes.insert(*at);
				// a copy of another register: where that was set before it in its block (by a call: its result)
				Varnode* source = nullptr;
				for (auto copy : ops[*at])
					if (copy->code() == CPUI_COPY && copy->getIn(0)->getSpace() == reg.space && copy->getIn(0)->getOffset() != reg.offset) {
						source = copy->getIn(0);
						break;
					}
				if (!source)
					return;
				VarnodeData from{ source->getSpace(), source->getOffset(), (uint4)source->getSize() };
				for (auto back = at; !starts.count(*back) && back != instructions.begin(); ) {
					--back;
					auto const& those = ops[*back];
					if (setter(*back, from) || std::any_of(those.begin(), those.end(), [](PcodeOp* other) { return other->isCall(); })) {
						result.Results[*back].push_back(from);
						break;
					}
				}
			};
			for (auto [begin, end] : local.Ranges) {
				auto first = std::lower_bound(instructions.begin(), instructions.end(), begin);
				auto last = std::lower_bound(instructions.begin(), instructions.end(), end);
				if (first != instructions.begin())
					add(first - 1, true);
				if (first != last)
					for (auto it = first; it != last - 1; ++it)
						add(it, false);
			}
			if (result.Makes.empty())
				continue;
			// (the same variable of other blocks)
			auto same = std::find_if(known.begin(), known.end(), [&](auto const& other) { return other.Name == local.Name && other.Type == type; });
			if (same == known.end())
				known.push_back(std::move(result));
			else {
				same->Makes.insert(result.Makes.begin(), result.Makes.end());
				for (auto& [at, places] : result.Results)
					same->Results[at].insert(same->Results[at].end(), places.begin(), places.end());
			}
		}
		catch (LowlevelError const&) {
			// a register the decompiler does not know, a type it does not take: the variable gets a name of its own
		}
	}
}

// The values of the variables of the symbols in registers (see RegisterLocal) in a function's code: of an instruction, the
// last it makes (what it puts in the register: an address it loads from is made before)
std::vector<std::pair<Varnode*, GhidraDecompiler::Impl::RegisterLocal const*>> GhidraDecompiler::Impl::RegisterValues(Funcdata* fd) const {
	std::vector<std::pair<Varnode*, RegisterLocal const*>> values;
	auto known = RegisterLocals.find(fd->getAddress().getOffset());
	if (known == RegisterLocals.end())
		return values;
	std::map<std::pair<RegisterLocal const*, uint64_t>, size_t> made;
	auto later = [](Varnode* a, Varnode* b) {
		auto x = a->getDef(), y = b->getDef();
		return x->getParent() == y->getParent() && x->getSeqNum().getOrder() > y->getSeqNum().getOrder();
	};
	for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
		auto vn = *it;
		if (!vn->isWritten() || vn->isAnnotation())
			continue;
		auto at = vn->getDef()->getAddr().getOffset();
		for (auto const& local : known->second) {
			auto size = local.Type->getSize();
			bool match = vn->getSize() == size && local.Makes.count(at);
			if (auto results = local.Results.find(at); !match && results != local.Results.end())
				for (auto const& from : results->second)
					if (vn->getSize() >= size && vn->getSpace() == from.space && vn->getOffset() < from.offset + from.size &&
						from.offset < vn->getOffset() + vn->getSize())
						match = true;
			if (match) {
				auto [where, added] = made.try_emplace({ &local, at }, values.size());
				if (added)
					values.emplace_back(vn, &local);
				else if (later(vn, values[where->second].first))
					values[where->second].first = vn;
				break;
			}
		}
	}
	return values;
}

// The variables of the symbols, of the types they have here
std::vector<GhidraDecompiler::Impl::FrameVariable> GhidraDecompiler::Impl::FrameOf(std::vector<Local> const& locals) {
	std::vector<FrameVariable> frame;
	for (auto const& v : locals)
		try {
			if (auto type = Convert(v.Type); type && type->getSize() > 0)
				frame.push_back({ v.Name, v.Offset, type });
		}
		catch (LowlevelError const&) {
		}
	return frame;
}

// A handler (a funclet) of the function a block is in: its second parameter is that function's establisher frame, a pointer
// to a structure of the variables there ("frame->h"). One that overlaps one placed before it (of another block, or the
// decompiler's where the symbols have one) is left out.
void GhidraDecompiler::Impl::ApplyFrame(Funcdata* fd, std::vector<FrameVariable> const& frame, std::string const& function,
	std::string const& reg) {
	// (in a register, the frame points among its variables: the structure begins at the lowest, the pointer is into it)
	int64_t shift = 0;
	if (!reg.empty())
		for (auto const& v : frame)
			shift = std::max(shift, -v.Offset);
	std::vector<Member> fields;
	std::unordered_set<std::string> names;
	int4 alignment = 1;
	int64_t end = 0;
	std::map<int64_t, int64_t> placed;	// [begin, end)
	for (auto const& v : frame) {
		auto size = (int64_t)v.Type->getSize();
		auto offset = v.Offset + shift;
		if (v.Name.empty() || offset < 0 || size <= 0 || names.count(v.Name))
			continue;
		auto next = placed.lower_bound(offset + size);
		if (next != placed.begin() && std::prev(next)->second > offset)
			continue;
		placed[offset] = offset + size;
		names.insert(v.Name);
		fields.push_back({ v.Name, (int4)offset, v.Type });
		alignment = std::max(alignment, v.Type->getAlignment());
		end = std::max(end, offset + size);
	}
	if (fields.empty())
		return;
	// (and to where the register points, at least: the saved ebp is there; a pointer is into its structure)
	if (!reg.empty())
		end = std::max(end, shift + 4);
	std::sort(fields.begin(), fields.end(), [](auto const& a, auto const& b) { return a.Offset < b.Offset; });
	// Named by the function ("Copy_frame": the last part of a qualified name, its letters and digits). Another set of variables
	// (the names the user gives the function's change them) has a structure of its own: "Copy_frame_2".
	std::string signature = reg + "+" + std::to_string(shift) + ";";
	for (auto const& f : fields)
		signature += f.Name + ":" + std::to_string(f.Offset) + ":" + f.Type->getName() + ";";
	auto base = function.substr(function.rfind(':') == std::string::npos ? 0 : function.rfind(':') + 1);
	for (auto& c : base)
		if (!isalnum((unsigned char)c) && c != '_')
			c = '_';
	base = (base.empty() ? std::string("function") : base) + "_frame";
	auto name = base;
	for (int n = 2; FrameTypes.count(name) && FrameTypes[name] != signature; n++)
		name = base + "_" + std::to_string(n);
	FrameTypes[name] = signature;
	// (one made before is that one: the library does not make it again)
	auto existing = Arch->types->findByName(name);
	auto type = existing && existing->getMetatype() == TYPE_STRUCT ? (TypeStruct*)existing : Arch->types->getTypeStruct(name);
	if (type->isIncomplete())
		DefineFields(type, "struct", (uint32_t)((end + alignment - 1) / alignment * alignment), alignment, fields);
	if (!reg.empty()) {
		// the register as the function is entered: "frame", a pointer into the structure (once: it is kept)
		try {
			auto const& r = Arch->translate->getRegister(reg);
			auto space = Arch->getDefaultDataSpace();
			Datatype* pointer = shift == 0 ? (Datatype*)Arch->types->getTypePointer((int4)r.size, type, space->getWordSize()) :
				Arch->types->getTypePointerRel((int4)r.size, type, Unknown(1), space->getWordSize(), (int4)shift, name + "_ptr");
			auto scope = fd->getScopeLocal();
			Address storage(r.space, r.offset), usepoint = fd->getAddress() + -1;
			if (auto entry = scope->findAddr(storage, usepoint)) {
				scope->retypeSymbol(entry->getSymbol(), pointer);
				return;
			}
			scope->setAttribute(scope->addSymbol("frame", pointer, storage, usepoint)->getSymbol(), Varnode::namelock | Varnode::typelock);
		}
		catch (LowlevelError const&) {
		}
		return;
	}
	try {
		auto& proto = fd->getFuncProto();
		auto space = Arch->getDefaultDataSpace();
		PrototypePieces pieces;
		pieces.model = Arch->defaultfp;
		pieces.name = fd->getName();
		pieces.outtype = proto.getOutputType();
		pieces.firstVarArgSlot = -1;
		pieces.intypes = { Unknown((uint32_t)space->getAddrSize()), Arch->types->getTypePointer(space->getAddrSize(), type, space->getWordSize()) };
		pieces.innames = { "", "frame" };
		proto.setPieces(pieces);
		proto.setInputLock(true);
		proto.setOutputLock(false);
	}
	catch (LowlevelError const&) {
	}
}

// A function that the compiler's specification replaces at its calls (by p-code of what the call does: one that moves the
// stack pointer, a prologue that is called...): true if it was not replaced before
bool GhidraDecompiler::Impl::ApplyFixup(Funcdata* fd) {
	auto it = Fixups.find(fd->getName());
	// (a thunk of one, of the linker's: "_guard_dispatch_icall$thunk$10345483385596137414")
	if (auto thunk = fd->getName().find("$thunk$"); it == Fixups.end() && thunk != std::string::npos)
		it = Fixups.find(fd->getName().substr(0, thunk));
	if (it == Fixups.end() || fd->getFuncProto().isInline())
		return false;
	auto id = Arch->pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, it->second);
	if (id < 0)
		return false;
	fd->getFuncProto().setInjectId(id);
	return true;
}

namespace {
	std::string Trim(std::string const& text) {
		auto first = text.find_first_not_of(" \t");
		if (first == std::string::npos)
			return {};
		return text.substr(first, text.find_last_not_of(" \t") - first + 1);
	}

	// the words of a type, without those that do not change its storage ("const struct _X" -> "_X")
	std::string WithoutQualifiers(std::string const& text) {
		std::istringstream in(text);
		std::string result;
		for (std::string word; in >> word; ) {
			if (word == "const" || word == "volatile" || word == "struct" || word == "union" || word == "enum" || word == "class")
				continue;
			result += (result.empty() ? "" : " ") + word;
		}
		return result;
	}

	bool StartsWith(std::string const& text, char const* prefix) {
		return text.rfind(prefix, 0) == 0;
	}

	// A line that calls a function: a "(" (not in a string or a comment) after a name, or after a ")" (a call through a
	// pointer). Not those of C ("if (", "sizeof(") nor the decompiler's operations (CONCAT44, SUB41, ZEXT48...).
	bool HasCall(std::string const& line) {
		static char const* const notCalls[] = { "if", "while", "for", "switch", "return", "sizeof" };
		static char const* const operations[] = { "CONCAT", "SUB", "ZEXT", "SEXT", "CARRY", "SCARRY", "SBORROW", "POPCOUNT", "LZCOUNT",
			"NAN", "ABS", "SQRT", "ROUND", "TRUNC", "FLOOR", "CEIL" };
		char quote = 0;
		for (size_t i = 0; i < line.size(); i++) {
			auto c = line[i];
			if (quote) {
				if (c == '\\')
					i++;
				else if (c == quote)
					quote = 0;
				continue;
			}
			if (c == '"' || c == '\'') {
				quote = c;
				continue;
			}
			if (c == '/' && i + 1 < line.size() && line[i + 1] == '*')
				break;
			if (c != '(')
				continue;
			auto end = i;
			while (end > 0 && line[end - 1] == ' ')
				end--;
			// "(*Var1)(5)", "(**(code **)(p + 8))(p)": a call through a pointer; not a cast ("(int *)(p + 4)")
			if (end > 0 && line[end - 1] == ')') {
				int depth = 0;
				size_t open = end - 1;
				for (; open < line.size(); open--) {
					if (line[open] == ')')
						depth++;
					else if (line[open] == '(' && --depth == 0)
						break;
				}
				if (open < line.size() && line.find_first_not_of(' ', open + 1) != std::string::npos &&
					line[line.find_first_not_of(' ', open + 1)] == '*')
					return true;
				continue;
			}
			auto begin = end;
			while (begin > 0 && (isalnum((unsigned char)line[begin - 1]) || line[begin - 1] == '_' || line[begin - 1] == ':'))
				begin--;
			auto word = line.substr(begin, end - begin);
			if (word.empty() || isdigit((unsigned char)word[0]) ||
				std::any_of(std::begin(notCalls), std::end(notCalls), [&](char const* k) { return word == k; }))
				continue;
			bool operation = std::any_of(std::begin(operations), std::end(operations), [&](char const* op) {
				return word.rfind(op, 0) == 0 && word.find_first_not_of("0123456789", strlen(op)) == std::string::npos;
			});
			if (!operation)
				return true;
		}
		return false;
	}

	// Ghidra puts a comment of its own line at a column of its own (20): it goes where the statement after it starts
	void IndentComments(std::string& code) {
		std::vector<std::string> lines;
		std::istringstream in(code);
		for (std::string line; std::getline(in, line); )
			lines.push_back(line);
		auto isComment = [](std::string const& line) {
			auto first = line.find_first_not_of(' ');
			return first != std::string::npos && line.compare(first, 2, "/*") == 0 && line.size() >= first + 4 &&
				line.compare(line.size() - 2, 2, "*/") == 0;
		};
		for (size_t i = 0; i < lines.size(); i++) {
			if (!isComment(lines[i]))
				continue;
			// the indentation of the next line that is not a comment
			size_t next = i + 1;
			while (next < lines.size() && isComment(lines[next]))
				next++;
			if (next >= lines.size())
				continue;
			auto indent = lines[next].find_first_not_of(' ');
			if (indent == std::string::npos)
				continue;
			lines[i] = std::string(indent, ' ') + lines[i].substr(lines[i].find_first_not_of(' '));
		}
		std::string result;
		for (auto const& line : lines)
			result += line + "\n";
		if (!code.empty() && code.back() != '\n' && !result.empty())
			result.pop_back();
		code = std::move(result);
	}

	// The braces a line opens (+) and closes (-), in order, outside of strings, characters and comments; 'lowest': the
	// lowest the count gets in it
	int BraceBalance(std::string const& line, int& lowest) {
		int depth = 0;
		lowest = 0;
		for (size_t i = 0; i < line.size(); i++) {
			auto ch = line[i];
			if (ch == '"' || ch == '\'') {
				for (i++; i < line.size() && line[i] != ch; i++)
					if (line[i] == '\\')
						i++;
			}
			else if (ch == '/' && i + 1 < line.size() && line[i + 1] == '*') {
				auto end = line.find("*/", i + 2);
				if (end == std::string::npos)
					break;
				i = end + 1;
			}
			else if (ch == '/' && i + 1 < line.size() && line[i + 1] == '/')
				break;
			else if (ch == '{')
				depth++;
			else if (ch == '}')
				lowest = std::min(lowest, --depth);
		}
		return depth;
	}

	// The caller's blocks (a __try, a C++ try) in the code: the lines made from the instructions of a block's ranges are put
	// between its opening line and its closing lines, a level deeper. They must be a sequence of whole statements: none of
	// other code among them, and the braces they open closed in them (the lines that close those that are left open are
	// taken too). Else, comments mark where the block begins and ends.
	void ShowBlocks(std::string& code, GhidraDecompiler::LineAddresses& addresses, std::vector<GhidraDecompiler::Block> const& blocks) {
		std::vector<std::string> lines;
		std::istringstream in(code);
		for (std::string line; std::getline(in, line); )
			lines.push_back(line);
		// (the addresses may have an entry for the end of the text, after its last line)
		if (addresses.size() < lines.size() || addresses.size() > lines.size() + 1)
			return;
		GhidraDecompiler::LineAddresses extra(addresses.begin() + lines.size(), addresses.end());
		addresses.resize(lines.size());
		// the indentation of a level: of the first line of the body
		std::string unit = "  ";
		for (size_t i = 0; i + 1 < lines.size(); i++)
			if (lines[i] == "{") {
				auto indent = lines[i + 1].find_first_not_of(' ');
				if (indent != std::string::npos && indent > 0)
					unit = std::string(indent, ' ');
				break;
			}
		auto indentOf = [](std::string const& line) {
			auto indent = line.find_first_not_of(' ');
			return indent == std::string::npos ? std::string() : line.substr(0, indent);
		};
		auto trimmed = [](std::string const& line) {
			auto first = line.find_first_not_of(' '), last = line.find_last_not_of(' ');
			return first == std::string::npos ? std::string() : line.substr(first, last - first + 1);
		};
		// a line that ends a statement (or is none: empty, a comment, a label, "{"); one that does not goes on in the next
		auto terminated = [&](size_t i) {
			auto text = trimmed(lines[i]);
			return text.empty() || text.back() == ';' || text.back() == '{' || text.back() == '}' || text.back() == ':' ||
				(text.size() >= 2 && text.compare(text.size() - 2, 2, "*/") == 0);
		};
		auto begins = [&](size_t i, size_t bodyBegin) { return i <= bodyBegin || terminated(i - 1); };
		// a label (the decompiler's, at the start of the line, not at the level of its statements)
		auto isLabel = [&](size_t i) {
			auto text = trimmed(lines[i]);
			return text.size() > 1 && text.back() == ':' && text.find(' ') == std::string::npos && text != "default:";
		};
		auto closeLine = [&](std::string const& indent, std::string const& text) {
			size_t tabs = 0;
			while (tabs < text.size() && text[tabs] == '\t')
				tabs++;
			std::string line = indent;
			for (size_t i = 0; i < tabs; i++)
				line += unit;
			return line + text.substr(tabs);
		};

		// the body of the function: between its braces (the line of its name has the address of its entry)
		size_t bodyBegin = 0, bodyEnd = lines.size();
		for (size_t i = 0; i < lines.size(); i++)
			if (lines[i] == "{") {
				bodyBegin = i + 1;
				break;
			}
		for (size_t i = lines.size(); i > bodyBegin; i--)
			if (lines[i - 1] == "}") {
				bodyEnd = i - 1;
				break;
			}
		// (a comment cannot be in a comment: the closing lines, as a comment, without theirs)
		auto uncommented = [](std::string text) {
			for (auto marker : { "/* ", " */", "/*", "*/" })
				for (size_t at; (at = text.find(marker)) != std::string::npos; )
					text.erase(at, strlen(marker));
			return text;
		};

		for (auto const& block : blocks) {
			auto inside = [&](uint64_t address) {
				return std::any_of(block.Ranges.begin(), block.Ranges.end(), [&](auto const& r) { return address >= r.first && address < r.second; });
			};
			// 1: of the block's code, -1: of other code, 0: of none (braces, declarations, comments) or of both (a statement
			// the decompiler made of instructions in it and after it): it may be in the block, but does not make it longer
			// (if none is only of its code, those of both are its: "return *p;" of a __try that is only that)
			bool loose = false;
			auto kindOf = [&](size_t i) {
				if (addresses[i].empty())
					return 0;
				auto in = std::count_if(addresses[i].begin(), addresses[i].end(), inside);
				return in == 0 ? -1 : in == (ptrdiff_t)addresses[i].size() || loose ? 1 : 0;
			};
			size_t first = bodyEnd, last = 0;
			for (int pass = 0; pass < 2 && first == bodyEnd; pass++) {
				loose = pass == 1;
				for (size_t i = bodyBegin; i < bodyEnd; i++)
					if (kindOf(i) == 1) {
						first = std::min(first, i);
						last = i;
					}
			}
			// (as comments: the closing lines without the code of the handlers in them)
			auto isClosing = [](std::string const& text) {
				auto first = text.find_first_not_of('\t');
				return first != std::string::npos && (text[first] == '}' || text.compare(first, 2, "/*") == 0);
			};
			std::string closing;
			for (auto const& text : block.Close)
				if (isClosing(text))
					closing += (closing.empty() ? "" : " ") + uncommented(text.substr(std::min(text.size(), text.find_first_not_of('\t'))));
			if (first == bodyEnd) {
				// none of its code is shown (the decompiler took it away, or it is only in other functions)
				if (bodyBegin > 0) {
					lines.insert(lines.begin() + bodyBegin, unit + "/* " + block.Open + " " + closing + " (the code it guards is not shown) */");
					addresses.insert(addresses.begin() + bodyBegin, std::vector<uint64_t>());
					bodyEnd++;
				}
				continue;
			}
			// Whole statements: none of other code among them, the braces they close opened in them, those they open closed (by
			// the lines after them that are not of other code). A block that begins in one the caller placed (an inner one, of
			// lines of their own) begins before it.
			// (the last line of the statements from 'from' to 'to', and after it those that close their braces; npos if they are not)
			auto closes = [&](size_t from, size_t to) {
				bool ok = begins(from, bodyBegin);
				int depth = 0;
				size_t end = to;
				for (size_t i = from; i <= end && ok; i++) {
					int lowest;
					auto change = BraceBalance(lines[i], lowest);
					ok = kindOf(i) != -1 && depth + lowest >= 0;
					depth += change;
				}
				while (ok && depth > 0 && end + 1 < bodyEnd && kindOf(end + 1) != -1) {
					int lowest;
					end++;
					auto change = BraceBalance(lines[end], lowest);
					ok = depth + lowest >= 0;
					depth += change;
				}
				return ok && depth == 0 && terminated(end) ? end : std::string::npos;
			};
			// (from the start of the statement it begins in, to its end)
			while (first > bodyBegin && !terminated(first - 1) && kindOf(first - 1) != -1)
				first--;
			while (last + 1 < bodyEnd && !terminated(last) && kindOf(last + 1) != -1)
				last++;
			bool whole = false;
			auto start = first;
			for (int attempt = 0; attempt < 64 && !whole; attempt++) {
				if (auto end = closes(first, last); end != std::string::npos) {
					whole = true;
					last = end;
				}
				else if (first > bodyBegin && kindOf(first - 1) == 0 && addresses[first - 1].empty() &&
					lines[first - 1].find('{') != std::string::npos)
					first--;	// (the line that opens the block it begins in)
				else
					break;
			}
			// (of one that may go on after its code: the whole statements that have the most lines of its code)
			if (!whole && block.Approximate) {
				size_t best = 0, bestFirst = 0, bestLast = 0;
				for (size_t from = start; from <= last; from++) {
					if (kindOf(from) != 1 || !begins(from, bodyBegin))
						continue;
					int depth = 0;
					size_t count = 0;
					for (size_t i = from; i < bodyEnd && kindOf(i) != -1; i++) {
						int lowest;
						auto change = BraceBalance(lines[i], lowest);
						if (depth + lowest < 0)
							break;
						depth += change;
						if (kindOf(i) == 1)
							count++;
						if (depth == 0 && terminated(i) && count > best) {
							best = count;
							bestFirst = from;
							bestLast = i;
						}
					}
				}
				if (best) {
					// the other lines of its code that call (where the compiler keeps the state exactly: what is called may
					// throw) are in it, though shown elsewhere
					auto name = block.Open.substr(0, block.Open.find_last_not_of(" {") + 1);
					for (size_t i = start; i <= last; i++)
						if ((i < bestFirst || i > bestLast) && kindOf(i) == 1 && HasCall(lines[i]))
							lines[i] += "  /* in the " + name + " */";
					whole = true;
					first = bestFirst;
					last = bestLast;
				}
			}
			// (of its first statement: a label is before the level of the statements)
			auto indent = indentOf(lines[first]);
			for (size_t i = first; i <= last; i++)
				if (!isLabel(i) && !trimmed(lines[i]).empty()) {
					indent = indentOf(lines[i]);
					break;
				}
			std::vector<std::string> after;
			if (whole) {
				for (size_t i = first; i <= last; i++)
					if (!lines[i].empty())
						lines[i] = unit + lines[i];
				for (auto const& text : block.Close)
					after.push_back(closeLine(indent, text));
				lines.insert(lines.begin() + first, indent + block.Open);
			}
			else {
				// (a comment for each part: "} catch (...) { ... }")
				std::string part;
				for (auto const& text : block.Close) {
					if (!isClosing(text))
						continue;
					auto line = uncommented(text.substr(std::min(text.size(), text.find_first_not_of('\t'))));
					if (!part.empty() && line.size() > 1 && line[0] == '}') {	// (a "}" alone ends the part)
						after.push_back(indent + "/* " + part + " */");
						part.clear();
					}
					part += (part.empty() ? "" : " ") + line;
				}
				if (!part.empty())
					after.push_back(indent + "/* " + part + " */");
				lines.insert(lines.begin() + first, indent + "/* " + uncommented(block.Open) + " */");
			}
			addresses.insert(addresses.begin() + first, std::vector<uint64_t>());
			last++;
			lines.insert(lines.begin() + last + 1, after.begin(), after.end());
			addresses.insert(addresses.begin() + last + 1, after.size(), std::vector<uint64_t>());
			bodyEnd += 1 + after.size();
		}

		addresses.insert(addresses.end(), extra.begin(), extra.end());
		std::string result;
		for (auto const& line : lines)
			result += line + "\n";
		code = std::move(result);
	}

	// Ghidra names a variable on the stack by its type, then the space and its offset ("uStack_c", "auStack_28", "lStackX_10"):
	// it is named local_ and the offset ("local_c", "local_28"; "localX_10" in the caller's part of the stack)
	std::string StackName(std::string const& name) {
		// (the type's letters: "u", "au", or of a type's name: "S" of SYSTEM_INFO)
		auto at = name.find("Stack");
		if (at == std::string::npos || !std::all_of(name.begin(), name.begin() + at, [](char c) { return isalpha((unsigned char)c) != 0; }))
			return {};
		auto rest = name.substr(at + 5);	// [X|Y]_offset
		size_t i = 0;
		if (i < rest.size() && (rest[i] == 'X' || rest[i] == 'Y'))
			i++;
		if (i + 1 >= rest.size() || rest[i] != '_' || rest.find_first_not_of("0123456789abcdef", i + 1) != std::string::npos)
			return {};
		return "local" + rest;
	}

	// Ghidra names the other variables by their type as well: a value in a register "uVar1" ("pcVar3"...), a global
	// variable "uRam0000000140003000". Without the type: "Var1", "Ram0000000140003000".
	// (the type's letters: "u", "pc", or of a type's name: "W" of WIN32_ERROR, "H" of HRESULT)
	std::string Untyped(std::string const& name) {
		for (char const* kind : { "Var", "Ram" }) {
			auto at = name.rfind(kind);
			auto length = strlen(kind);
			if (at == std::string::npos || at == 0 || name.size() <= at + length ||
				name.find_first_not_of(*kind == 'V' ? "0123456789" : "0123456789abcdef", at + length) != std::string::npos)
				continue;
			bool letters = std::all_of(name.begin(), name.begin() + at, [](char c) { return isalpha((unsigned char)c) != 0; });
			if (letters)
				return name.substr(at);
		}
		return {};
	}

	std::string Hex(uint64_t value) {
		std::ostringstream text;
		text << "0x" << std::hex << std::uppercase << value;
		return text.str();
	}
}

// A type by its name: the decompiler's (its own, and those of the symbols it was given), one of the symbols, or a name C
// and Windows have for an integer or a pointer
Datatype* GhidraDecompiler::Impl::NamedType(std::string const& name) {
	auto types = Arch->types;
	if (name == "void")
		return types->getTypeVoid();
	if (auto type = types->findByName(name))
		return type;
	if (StartsWith(name, "undefined"))
		if (auto type = types->findByName("undef" + name.substr(9)))
			return type;
	if (TypeNames && Types)
		if (auto id = TypeNames(name))
			if (auto type = Convert(id); type && type->getSize() > 0)
				return type;
	auto space = Arch->getDefaultDataSpace();
	int4 pointer = space->getAddrSize();
	bool windows = Target.find("windows") != std::string::npos;
	struct Synonym {
		char const* Name;
		int4 Size;		// 0: of a pointer, -1: of a long (4 on Windows; elsewhere a pointer's: 8 of LP64, 4 of 32 bit code)
		type_metatype Meta;
		char const* Pointee;	// of a pointer: what it points to
	};
	static const Synonym synonyms[] = {
		{ "signed char", 1, TYPE_INT }, { "unsigned char", 1, TYPE_UINT }, { "short", 2, TYPE_INT }, { "short int", 2, TYPE_INT },
		{ "signed short", 2, TYPE_INT }, { "unsigned short", 2, TYPE_UINT }, { "signed", 4, TYPE_INT }, { "signed int", 4, TYPE_INT },
		{ "unsigned", 4, TYPE_UINT }, { "unsigned int", 4, TYPE_UINT }, { "long", -1, TYPE_INT }, { "long int", -1, TYPE_INT },
		{ "signed long", -1, TYPE_INT }, { "unsigned long", -1, TYPE_UINT }, { "long long", 8, TYPE_INT },
		{ "signed long long", 8, TYPE_INT }, { "unsigned long long", 8, TYPE_UINT }, { "__int8", 1, TYPE_INT },
		{ "__int16", 2, TYPE_INT }, { "__int32", 4, TYPE_INT }, { "__int64", 8, TYPE_INT }, { "unsigned __int8", 1, TYPE_UINT },
		{ "unsigned __int16", 2, TYPE_UINT }, { "unsigned __int32", 4, TYPE_UINT }, { "unsigned __int64", 8, TYPE_UINT },
		{ "int8_t", 1, TYPE_INT }, { "uint8_t", 1, TYPE_UINT }, { "int16_t", 2, TYPE_INT }, { "uint16_t", 2, TYPE_UINT },
		{ "int32_t", 4, TYPE_INT }, { "uint32_t", 4, TYPE_UINT }, { "int64_t", 8, TYPE_INT }, { "uint64_t", 8, TYPE_UINT },
		{ "size_t", 0, TYPE_UINT }, { "uintptr_t", 0, TYPE_UINT }, { "intptr_t", 0, TYPE_INT }, { "ptrdiff_t", 0, TYPE_INT },
		{ "ssize_t", 0, TYPE_INT }, { "BYTE", 1, TYPE_UINT }, { "UCHAR", 1, TYPE_UINT }, { "CHAR", 1, TYPE_INT },
		{ "BOOLEAN", 1, TYPE_UINT }, { "WORD", 2, TYPE_UINT }, { "USHORT", 2, TYPE_UINT }, { "SHORT", 2, TYPE_INT },
		{ "DWORD", 4, TYPE_UINT }, { "UINT", 4, TYPE_UINT }, { "ULONG", 4, TYPE_UINT }, { "INT", 4, TYPE_INT }, { "LONG", 4, TYPE_INT },
		{ "BOOL", 4, TYPE_INT }, { "NTSTATUS", 4, TYPE_INT }, { "HRESULT", 4, TYPE_INT }, { "QWORD", 8, TYPE_UINT },
		{ "DWORD64", 8, TYPE_UINT }, { "ULONG64", 8, TYPE_UINT }, { "ULONGLONG", 8, TYPE_UINT }, { "LONG64", 8, TYPE_INT },
		{ "LONGLONG", 8, TYPE_INT }, { "SIZE_T", 0, TYPE_UINT }, { "ULONG_PTR", 0, TYPE_UINT }, { "DWORD_PTR", 0, TYPE_UINT },
		{ "UINT_PTR", 0, TYPE_UINT }, { "LONG_PTR", 0, TYPE_INT }, { "INT_PTR", 0, TYPE_INT },
		{ "HANDLE", 0, TYPE_PTR, "void" }, { "PVOID", 0, TYPE_PTR, "void" }, { "LPVOID", 0, TYPE_PTR, "void" },
		{ "LPCVOID", 0, TYPE_PTR, "void" }, { "HMODULE", 0, TYPE_PTR, "void" }, { "HINSTANCE", 0, TYPE_PTR, "void" },
		{ "HKEY", 0, TYPE_PTR, "void" }, { "HWND", 0, TYPE_PTR, "void" }, { "LPSTR", 0, TYPE_PTR, "char" },
		{ "LPCSTR", 0, TYPE_PTR, "char" }, { "PSTR", 0, TYPE_PTR, "char" }, { "PCSTR", 0, TYPE_PTR, "char" },
		{ "LPWSTR", 0, TYPE_PTR, "wchar_t" }, { "LPCWSTR", 0, TYPE_PTR, "wchar_t" }, { "PWSTR", 0, TYPE_PTR, "wchar_t" },
		{ "PCWSTR", 0, TYPE_PTR, "wchar_t" },
	};
	if (name == "WCHAR")
		return types->findByName("wchar_t");
	for (auto const& synonym : synonyms) {
		if (name != synonym.Name)
			continue;
		if (synonym.Meta == TYPE_PTR)
			return types->getTypePointer(pointer, NamedType(synonym.Pointee), space->getWordSize());
		auto size = synonym.Size == 0 ? pointer : synonym.Size < 0 ? (windows ? 4 : pointer) : synonym.Size;
		return types->getBase(size, synonym.Meta);
	}
	return nullptr;
}

// A type as C writes it: a name, then '*'s, then an array's count ("char *", "BYTE[16]", "struct _LIST_ENTRY *"). Null,
// with the reason, if it is not one a variable can have.
Datatype* GhidraDecompiler::Impl::ParseType(std::string const& text, std::string& error) {
	auto rest = Trim(text);
	uint32_t count = 0;
	if (!rest.empty() && rest.back() == ']') {
		auto open = rest.rfind('[');
		auto digits = open == std::string::npos ? std::string() : Trim(rest.substr(open + 1, rest.size() - open - 2));
		if (digits.empty() || digits.find_first_not_of("0123456789") != std::string::npos || digits.size() > 7) {
			error = "'" + text + "' is not a type (the size of an array is a number)";
			return nullptr;
		}
		count = (uint32_t)std::stoul(digits);
		rest = Trim(rest.substr(0, open));
	}
	int pointers = 0;
	while (!rest.empty() && rest.back() == '*') {
		pointers++;
		rest = Trim(rest.substr(0, rest.size() - 1));
	}
	auto name = WithoutQualifiers(rest);
	if (name.empty()) {
		error = "'" + text + "' is not a type";
		return nullptr;
	}
	auto type = NamedType(name);
	if (!type) {
		error = "the type '" + name + "' is not known";
		return nullptr;
	}
	auto types = Arch->types;
	auto space = Arch->getDefaultDataSpace();
	for (int i = 0; i < pointers; i++)
		type = types->getTypePointer(space->getAddrSize(), type, space->getWordSize());
	if (count) {
		if (type->getSize() <= 0) {
			error = "'" + text + "' is not a type a variable can have";
			return nullptr;
		}
		type = types->getTypeArray((int4)count, type);
	}
	if (type->getMetatype() == TYPE_VOID || type->getSize() <= 0) {
		error = "a variable cannot be '" + text + "'";
		return nullptr;
	}
	return type;
}

// a type as C writes it (as ParseType reads it)
std::string GhidraDecompiler::Impl::TypeText(Datatype const* type) {
	if (!type)
		return {};
	switch (type->getMetatype()) {
		case TYPE_PTR:
		{
			auto pointee = TypeText(static_cast<TypePointer const*>(type)->getPtrTo());
			return pointee + (!pointee.empty() && pointee.back() == '*' ? "*" : " *");
		}
		case TYPE_ARRAY:
		{
			auto array = static_cast<TypeArray const*>(type);
			return TypeText(array->getBase()) + "[" + std::to_string(array->numElements()) + "]";
		}
		default:
			return type->getDisplayName().empty() ? "undef" + std::to_string(type->getSize()) : type->getDisplayName();
	}
}

// The user's changes to the variables of a function (made before it is decompiled, after the prototype and the locals of
// the symbols are set): the parameters are set together, in the prototype, which is then locked; the others are symbols
// of the function's scope, their names (and, if retyped, their types) locked
void GhidraDecompiler::Impl::ApplyChanges(Funcdata* fd, std::vector<VariableChange> const& changes) {
	auto say = [&](VariableChange const& change, std::string const& what) {
		Messages << change.Name << ": " << what << "\n";
	};
	auto typeOf = [&](VariableChange const& change) -> Datatype* {
		std::string error;
		auto type = ParseType(change.Type, error);
		if (!type)
			say(change, error);
		return type;
	};

	// the parameters
	std::map<int, VariableChange const*> parameters;
	for (auto const& change : changes)
		if (StartsWith(change.Key, "param:"))
			parameters[std::atoi(change.Key.c_str() + 6)] = &change;
	if (!parameters.empty() && parameters.begin()->first >= 0 && parameters.rbegin()->first < 256) {
		auto& proto = fd->getFuncProto();
		bool locked = proto.isInputLocked(), outputLocked = proto.isOutputLocked(), modelLocked = proto.isModelLocked();
		PrototypePieces pieces;
		if (locked)
			proto.getPieces(pieces);
		else {
			// the parameters the decompiler found: all of them are among the changes (the user's, and the others with it)
			pieces.model = proto.hasModel() ? Arch->getModel(proto.getModelName()) : Arch->defaultfp;
			pieces.outtype = proto.getOutputType();
			pieces.firstVarArgSlot = -1;
			for (int i = 0; i <= parameters.rbegin()->first; i++) {
				pieces.intypes.push_back(Unknown((uint32_t)Arch->getDefaultDataSpace()->getAddrSize()));
				pieces.innames.push_back("param_" + std::to_string(i + 1));
			}
		}
		pieces.name = fd->getName();
		bool ok = true;
		for (auto [index, change] : parameters) {
			if (index >= (int)pieces.intypes.size()) {
				say(*change, "the function has no parameter " + std::to_string(index + 1));
				continue;
			}
			if (change->Retyped || !locked) {
				if (auto type = typeOf(*change))
					pieces.intypes[index] = type;
				else if (!locked)
					ok = false;
			}
			pieces.innames[index] = change->Name;
		}
		if (ok) {
			try {
				proto.setPieces(pieces);
				proto.setOutputLock(outputLocked);
				proto.setModelLock(modelLocked);
			}
			catch (LowlevelError const& e) {
				Messages << "The parameters could not be changed: " << e.explain << "\n";
			}
		}
	}

	// The other variables. A symbol is kept from one analysis to the next only if its type is locked: one that is only
	// renamed is locked to bytes of its size (which leaves the decompiler free to find their type, as Ghidra does with
	// "undef" types), unless it is larger than a register (an array: its type is kept).
	auto scope = fd->getScopeLocal();
	for (auto const& change : changes) {
		if (StartsWith(change.Key, "param:"))
			continue;
		// one of the symbols in a register: when its values are found
		if (StartsWith(change.Key, "pdb:")) {
			if (!change.Retyped || typeOf(change))
				RegisterChanges[fd->getAddress().getOffset()][change.Key.substr(4)] = change;
			continue;
		}
		auto type = typeOf(change);
		if (!type)
			continue;
		if (!change.Retyped)
			if (auto size = type->getSize(); size == 1 || size == 2 || size == 4 || size == 8)
				type = Unknown((uint32_t)size);
		uint4 locks = Varnode::namelock | Varnode::typelock;
		try {
			auto at = change.Key.find('@');
			auto where = at == std::string::npos ? 0 : std::stoull(change.Key.substr(at + 1), nullptr, 0);
			Address usepoint = where ? Address(Arch->getDefaultCodeSpace(), where) : Address();
			if (StartsWith(change.Key, "stack:")) {
				auto stack = Arch->getStackSpace();
				Address addr(stack, stack->wrapOffset((uintb)std::stoll(change.Key.substr(6))));
				// a variable of the symbols there is changed, rather than replaced
				if (auto entry = scope->findAddr(addr, Address()); entry && entry->getAddr() == addr) {
					auto sym = entry->getSymbol();
					scope->renameSymbol(sym, change.Name);
					if (change.Retyped)
						scope->retypeSymbol(sym, type);
					scope->setAttribute(sym, locks);
				}
				else if (scope->findOverlap(addr, type->getSize()))
					say(change, "the type is larger than the variable's place on the stack");
				else
					scope->setAttribute(scope->addSymbol(change.Name, type, addr, Address())->getSymbol(), locks);
			}
			else if (StartsWith(change.Key, "reg:") && at != std::string::npos) {
				auto name = change.Key.substr(4, at - 4);
				auto const& reg = Arch->translate->getRegister(name);
				if ((uint4)type->getSize() != reg.size) {
					say(change, "the variable is in " + name + ", its type is of " + std::to_string(reg.size) + " bytes");
					continue;
				}
				scope->setAttribute(scope->addSymbol(change.Name, type, Address(reg.space, reg.offset), usepoint)->getSymbol(), locks);
			}
			else if (StartsWith(change.Key, "hash:") && at != std::string::npos) {
				auto hash = std::stoull(change.Key.substr(5, at - 5), nullptr, 16);
				scope->setAttribute(scope->addDynamicSymbol(change.Name, type, usepoint, hash), locks);
			}
		}
		catch (LowlevelError const& e) {
			say(change, e.explain);
		}
		catch (std::exception const&) {
			say(change, "it is not known which variable it is (" + change.Key + ")");
		}
	}
}

// What identifies a variable from one decompilation to the next (see Variable); empty if there is nothing that does
std::string GhidraDecompiler::Impl::KeyOf(Funcdata* fd, Symbol* sym, Varnode* vn) const {
	if (sym->getCategory() == Symbol::function_parameter)
		return "param:" + std::to_string(sym->getCategoryIndex());
	if (auto it = RegisterKeys.find(sym); it != RegisterKeys.end())
		return it->second;
	auto entry = sym->getFirstWholeMap();
	if (!entry)
		return {};
	auto use = [&] {
		auto first = entry->getFirstUseAddress();
		return first.isInvalid() ? std::string("0") : Hex(first.getOffset());
	};
	if (sym->getScope()->isGlobal())
		return entry->isDynamic() ? std::string() : "global:" + Hex(entry->getAddr().getOffset());
	if (entry->isDynamic()) {
		std::ostringstream text;
		text << "hash:" << std::hex << std::uppercase << entry->getHash() << "@" << use();
		return text.str();
	}
	auto const& addr = entry->getAddr();
	auto space = addr.getSpace();
	if (space == Arch->getStackSpace()) {
		auto bits = space->getAddrSize() * 8;
		auto offset = (int64_t)addr.getOffset();
		if (bits < 64 && (offset & (1LL << (bits - 1))))
			offset -= 1LL << bits;
		return "stack:" + std::to_string(offset);
	}
	if (space->getType() == IPTR_PROCESSOR && space != Arch->getDefaultDataSpace()) {
		auto name = Arch->translate->getRegisterName(space, addr.getOffset(), entry->getSize());
		return name.empty() ? std::string() : "reg:" + name + "@" + use();
	}
	if (space->getType() == IPTR_INTERNAL && vn) {
		// a temporary: by the operations it is between
		DynamicHash hash;
		hash.uniqueHash(vn, fd);
		if (hash.getHash() == 0)
			return {};
		std::ostringstream text;
		text << "hash:" << std::hex << std::uppercase << hash.getHash() << "@" << Hex(hash.getAddress().getOffset());
		return text.str();
	}
	return {};
}

// The variables a function shows: those that have a name of their own (not the part of another one)
void GhidraDecompiler::Impl::CollectVariables(Funcdata* fd, Variables& variables) const {
	variables.clear();
	std::unordered_set<Symbol*> seen;
	auto constants = Arch->getConstantSpace();
	for (int4 i = 0; i < Arch->numSpaces(); i++) {
		auto space = Arch->getSpace(i);
		if (!space || space == constants)
			continue;
		for (auto it = fd->beginLoc(space); it != fd->endLoc(space); ++it) {
			auto vn = *it;
			if (vn->isFree())
				continue;
			auto high = vn->getHigh();
			if (!high || high->getNameRepresentative() != vn || high->getSymbolOffset() >= 0)
				continue;
			auto sym = high->getSymbol();
			if (!sym || sym->getName().empty() || !seen.insert(sym).second)
				continue;
			auto key = KeyOf(fd, sym, vn);
			if (!key.empty())
				variables.push_back({ sym->getName(), TypeText(sym->getType()), key, (uint32_t)std::max(0, sym->getType()->getSize()) });
		}
	}
	// and those of the function that are only referred to (an array on the stack, whose address is passed on)
	auto scope = fd->getScopeLocal();
	auto add = [&](SymbolEntry const* entry) {
		auto sym = entry->getSymbol();
		if (!sym || sym->getName().empty() || !seen.insert(sym).second)
			return;
		auto key = KeyOf(fd, sym, nullptr);
		if (!key.empty())
			variables.push_back({ sym->getName(), TypeText(sym->getType()), key, (uint32_t)std::max(0, sym->getType()->getSize()) });
	};
	for (auto it = scope->begin(); it != scope->end(); ++it)
		add(*it);
	for (auto it = scope->beginDynamic(); it != scope->endDynamic(); ++it)
		add(&*it);
}

bool GhidraDecompiler::Initialize(std::wstring const& languagesFolder, std::string& error) {
	namespace fs = std::filesystem;
	// (the folder as a message names it)
	auto shown = [&] {
		auto text = fs::path(languagesFolder).u8string();
		return std::string(text.begin(), text.end());
	};
	// The decompiler's file names are narrow: a folder that is not ASCII is not found (silently)
	if (std::any_of(languagesFolder.begin(), languagesFolder.end(), [](wchar_t ch) { return ch > 0x7F; })) {
		error = "The decompiler cannot open its language files: the path of their folder is not ASCII (" + shown() + ")";
		return false;
	}
	// The folder and its subfolders (one per processor). The languages are those their .ldefs files declare: without one,
	// each would be "No sleigh specification for ...", which does not say that the files are missing.
	std::vector<fs::path> folders{ languagesFolder };
	std::error_code ec;
	for (auto const& entry : fs::directory_iterator(languagesFolder, ec))
		if (entry.is_directory())
			folders.push_back(entry.path());
	auto hasDefinitions = [](fs::path const& folder) {
		std::error_code ec;
		for (auto const& entry : fs::directory_iterator(folder, ec))
			if (entry.path().extension() == L".ldefs")
				return true;
		return false;
	};
	if (std::none_of(folders.begin(), folders.end(), hasDefinitions)) {
		error = "The decompiler's language files are not in " + shown();
		return false;
	}

	if (s_Initialized)
		return true;
	try {
		std::vector<std::string> paths;
		for (auto const& folder : folders)
			paths.push_back(folder.string());
		startDecompilerLibrary(paths);
		s_Initialized = true;
		return true;
	}
	catch (LowlevelError const& e) {
		error = e.explain;
	}
	return false;
}

GhidraDecompiler::GhidraDecompiler(std::string const& target, ReadMemory read) : m_Impl(std::make_unique<Impl>()) {
	m_Impl->Target = target;
	m_Impl->Read = std::move(read);
}

GhidraDecompiler::~GhidraDecompiler() = default;

bool GhidraDecompiler::Open(std::string& error) {
	if (m_Impl->Arch)
		return true;
	if (!s_Initialized) {
		error = "The decompiler is not initialized";
		return false;
	}
	try {
		auto arch = std::make_unique<CallbackArchitecture>(m_Impl->Target, m_Impl->Read, &m_Impl->Messages);
		DocumentStorage store;
		arch->init(store);
		// the printer of C with strings, in the place of Ghidra's (with its settings)
		auto print = new StringPrintC(arch.get(), "c-language");
		m_Impl->Printer = print;
		print->setOutputStream(arch->print->getOutputStream());
		print->initializeFromArchitecture();
		print->setBraceFormatFunction(Emit::next_line);	// the function's brace right below its declaration (not after a blank line)
		arch->printlist.push_back(print);
		arch->print = print;
		print->adjustTypeOperators();
		// The functions that the compiler's call fixups are for: the library registers the fixups by their names only
		// (Ghidra itself gives them to the functions by name)
		if (auto spec = store.getTag("compiler_spec")) {
			for (auto fixup : spec->getChildren()) {
				if (fixup->getName() != "callfixup")
					continue;
				try {
					auto const& name = fixup->getAttributeValue("name");
					for (auto target : fixup->getChildren())
						if (target->getName() == "target")
							m_Impl->Fixups[target->getAttributeValue("name")] = name;
				}
				catch (DecoderError const&) {
				}
			}
		}
		m_Impl->Arch = std::move(arch);
		return true;
	}
	catch (LowlevelError const& e) {
		error = e.explain;
	}
	catch (DecoderError const& e) {
		error = e.explain;
	}
	return false;
}

void GhidraDecompiler::AddFunction(uint64_t address, std::string const& name) {
	auto arch = m_Impl->Arch.get();
	if (!arch || name.empty())
		return;
	try {
		Address addr(arch->getDefaultCodeSpace(), address);
		auto global = arch->symboltab->getGlobalScope();
		if (global->queryFunction(addr))
			return;
		std::string basename;
		auto scope = ScopeOf(arch, name, basename);
		scope->addFunction(addr, basename);
	}
	catch (LowlevelError const&) {
		// a name the decompiler does not take: the function keeps a name of its own
	}
}

void GhidraDecompiler::AddSection(uint64_t address, uint64_t size, std::string const& name) {
	// a C identifier of its name: ".data" -> data, ".CRT$XCU" -> CRT_XCU
	std::string id;
	for (auto c : name)
		if (c != '.' || !id.empty())
			id += isalnum((unsigned char)c) || c == '_' ? c : '_';
	if (id.empty() || isdigit((unsigned char)id[0]))
		id = "section" + id;
	if (size)
		m_Impl->Sections[address + size] = { address, id };
}

std::string GhidraDecompiler::Impl::SectionName(std::string const& ram) const {
	if (ram.size() <= 3 || ram.compare(0, 3, "Ram") != 0)
		return {};
	auto address = std::stoull(ram.substr(3), nullptr, 16);
	auto it = Sections.upper_bound(address);
	if (it == Sections.end() || address < it->second.first)
		return {};
	std::ostringstream text;
	text << it->second.second << '_' << std::hex << std::uppercase << address;
	return text.str();
}

void GhidraDecompiler::AddReadOnly(uint64_t address, uint64_t size) {
	auto arch = m_Impl->Arch.get();
	if (!arch || size == 0)
		return;
	auto space = arch->getDefaultDataSpace();
	arch->symboltab->setPropertyRange(Varnode::readonly, Range(space, address, address + size - 1));
}

void GhidraDecompiler::SetExternalArea(uint64_t address) {
	m_Impl->NextExternal = address;
}

// The function an import is: a function without code (outside the image), and an external reference from the slot to it,
// which makes a call through the slot a call of the function
uint64_t GhidraDecompiler::AddImport(uint64_t slot, std::string const& name, std::string const& module) {
	auto arch = m_Impl->Arch.get();
	if (!arch || name.empty() || m_Impl->NextExternal == 0)
		return 0;
	try {
		Address target(arch->getDefaultCodeSpace(), m_Impl->NextExternal);
		m_Impl->NextExternal += 16;
		auto global = arch->symboltab->getGlobalScope();
		global->addFunction(target, name)->getFunction()->setNoCode(true);
		global->addExternalRef(Address(arch->getDefaultDataSpace(), slot), target, name);
		if (!module.empty())
			m_Impl->ImportModules[target.getOffset()] = module;
		return target.getOffset();
	}
	catch (LowlevelError const&) {
		// a name the decompiler does not take: the call stays a call through the pointer
	}
	return 0;
}

void GhidraDecompiler::SetTypeSource(TypeSource source) {
	m_Impl->Types = std::move(source);
}

void GhidraDecompiler::SetPrototypeSource(PrototypeSource source) {
	m_Impl->Prototypes = std::move(source);
}

void GhidraDecompiler::SetDeclarationSource(DeclarationSource source) {
	m_Impl->Declarations = std::move(source);
}

void GhidraDecompiler::SetNameSource(NameSource source) {
	m_Impl->Names = std::move(source);
}

void GhidraDecompiler::SetLocalSource(LocalSource source) {
	m_Impl->Locals = std::move(source);
}

void GhidraDecompiler::SetTypeNameSource(TypeNameSource source) {
	m_Impl->TypeNames = std::move(source);
}

void GhidraDecompiler::SetChangeSource(ChangeSource source) {
	m_Impl->Changes = std::move(source);
}

void GhidraDecompiler::SetCommentSource(CommentSource source) {
	m_Impl->Comments = std::move(source);
}

void GhidraDecompiler::AddClass(std::string const& name, std::vector<std::string> const& virtualFunctions) {
	auto arch = m_Impl->Arch.get();
	if (!arch || name.empty() || m_Impl->Classes.count(name))
		return;
	try {
		auto types = arch->types;
		auto space = arch->getDefaultDataSpace();
		int4 pointer = space->getAddrSize();
		if (auto existing = types->findByName(name); existing) {
			m_Impl->Classes[name] = existing;	// (one of the symbols' types)
			return;
		}
		// the vtable: a pointer to code for each virtual function (names of their own: a C identifier each, once)
		auto code = types->getTypePointer(pointer, types->getTypeCode(), space->getWordSize());
		std::vector<Impl::Member> slots;
		std::unordered_set<std::string> names;
		for (size_t i = 0; i < virtualFunctions.size(); i++) {
			auto field = virtualFunctions[i];
			for (auto& c : field)
				if (!isalnum((unsigned char)c) && c != '_')
					c = '_';
			if (field.empty() || isdigit((unsigned char)field[0]) || !names.insert(field).second)
				field = "vfunc_" + std::to_string(i);
			names.insert(field);
			slots.push_back({ field, (int4)(i * pointer), code });
		}
		auto vtable = types->getTypeStruct(name + "_vtbl");
		if (vtable->isIncomplete() && !slots.empty())
			m_Impl->DefineFields(vtable, "struct", (uint32_t)(slots.size() * pointer), pointer, slots);
		// the object: its vtable, then what is not known (its fields: field_0x10...)
		constexpr uint32_t Size = 0x400;
		auto object = types->getTypeStruct(name);
		if (object->isIncomplete())
			m_Impl->DefineFields(object, "struct", Size, pointer, { { "vftable", 0, types->getTypePointer(pointer, vtable, space->getWordSize()) } });
		m_Impl->Classes[name] = object;
	}
	catch (LowlevelError const&) {
	}
}

bool GhidraDecompiler::ParameterStores(uint64_t address, int depth, std::vector<ParameterStore>& stores, std::string& error) {
	std::set<uint64_t> seen;
	auto one = [&](auto&& self, uint64_t at, int level) -> bool {
		if (!seen.insert(at).second)
			return true;
		// (a function it calls that is not decompiled, an import, is passed over)
		std::string code, failed;
		if (!Decompile(at, {}, code, failed)) {
			if (at == address)
				error = failed;
			return at != address;
		}
		auto arch = m_Impl->Arch.get();
		auto fd = arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), at));
		if (!fd || !fd->isProcStarted())
			return true;
		// (a function of no parameters that calls others, a stub, passes its own on: GsDriverEntry calls DriverEntry, with the
		// registers it was called with)
		auto& proto = fd->getFuncProto();
		auto first = proto.numParams() > 0 ? proto.getParam(0) : nullptr;
		auto param = first ? fd->findVarnodeInput(first->getSize(), first->getAddress()) : nullptr;
		if (!param) {
			if (level > 0 && proto.numParams() == 0)
				for (int4 c = 0; c < fd->numCalls(); c++) {
					auto fc = fd->getCallSpecs(c);
					if (fc->getOp() && !fc->getOp()->isDead() && fc->getOp()->code() == CPUI_CALL && !fc->getEntryAddress().isInvalid())
						if (!self(self, fc->getEntryAddress().getOffset(), level - 1))
							return false;
				}
			return true;
		}
		// through copies and casts
		auto strip = [](Varnode* vn) {
			for (int i = 0; i < 8 && vn->isWritten() && (vn->getDef()->code() == CPUI_COPY || vn->getDef()->code() == CPUI_CAST); i++)
				vn = vn->getDef()->getIn(0);
			return vn;
		};
		// the offset from the parameter a pointer is at (an index: the offset of the array)
		// (through: a pointer loaded from the object, once: the offset it is loaded from; the offset is then in what it points to)
		auto offsetOf = [&](Varnode* vn, int64_t& offset, bool& indexed, int64_t* through = nullptr) {
			offset = 0;
			indexed = false;
			int64_t inner = 0;
			bool loaded = false;
			if (through)
				*through = -1;
			for (int i = 0; i < 24; i++) {
				vn = strip(vn);
				if (vn == param) {
					if (loaded) {
						if (indexed)
							return false;
						*through = offset;
						offset = inner;
					}
					return true;
				}
				if (!vn->isWritten())
					return false;
				auto op = vn->getDef();
				if (op->code() == CPUI_LOAD) {
					if (!through || loaded || indexed)
						return false;
					loaded = true;
					inner = offset;
					offset = 0;
					vn = op->getIn(1);
					continue;
				}
				switch (op->code()) {
					case CPUI_INT_ADD: case CPUI_PTRSUB:
						if (op->getIn(1)->isConstant()) {
							offset += (int64_t)op->getIn(1)->getOffset();
							vn = op->getIn(0);
							continue;
						}
						if (op->code() == CPUI_INT_ADD && op->getIn(0)->isConstant()) {
							offset += (int64_t)op->getIn(0)->getOffset();
							vn = op->getIn(1);
							continue;
						}
						if (op->code() == CPUI_INT_ADD) {	// base + index * size
							indexed = true;
							vn = op->getIn(0);
							continue;
						}
						return false;
					case CPUI_PTRADD:
						if (op->getIn(1)->isConstant())
							offset += (int64_t)(op->getIn(1)->getOffset() * op->getIn(2)->getOffset());
						else
							indexed = true;
						vn = op->getIn(0);
						continue;
					default:
						return false;
				}
			}
			return false;
		};
		// a constant (an address: PTRSUB(0, address))
		auto constantOf = [&](Varnode* vn, uint64_t& value) {
			vn = strip(vn);
			if (vn->isConstant()) {
				value = vn->getOffset();
				return true;
			}
			if (vn->isWritten() && vn->getDef()->code() == CPUI_PTRSUB && vn->getDef()->getIn(0)->isConstant() &&
				vn->getDef()->getIn(0)->getOffset() == 0 && vn->getDef()->getIn(1)->isConstant()) {
				value = vn->getDef()->getIn(1)->getOffset();
				return true;
			}
			return false;
		};
		for (auto it = fd->beginOp(CPUI_STORE); it != fd->endOp(CPUI_STORE); ++it) {
			auto op = *it;
			if (op->isDead())
				continue;
			int64_t offset, through;
			bool indexed;
			uint64_t value;
			if (offsetOf(op->getIn(1), offset, indexed, &through) && constantOf(op->getIn(2), value))
				stores.push_back({ offset, value, indexed, at, through });
		}
		// the functions it passes the parameter to (first)
		std::vector<uint64_t> callees;
		for (int4 c = 0; c < fd->numCalls(); c++) {
			auto fc = fd->getCallSpecs(c);
			auto op = fc->getOp();
			if (!op || op->isDead() || op->code() != CPUI_CALL || op->numInput() < 2)
				continue;
			int64_t offset;
			bool indexed;
			if (offsetOf(op->getIn(1), offset, indexed) && offset == 0 && !indexed)
				callees.push_back(fc->getEntryAddress().getOffset());
		}
		if (level > 0)
			for (auto callee : callees)
				if (!self(self, callee, level - 1))
					return false;
		return true;
	};
	try {
		return one(one, address, depth);
	}
	catch (LowlevelError const& e) {
		error = e.explain;
		return false;
	}
}

bool GhidraDecompiler::CallArguments(uint64_t function, std::string const& callee, int argument, std::vector<CallArgument>& arguments,
	std::string& error) {
	std::string code;
	if (!Decompile(function, {}, code, error))
		return false;
	try {
		auto arch = m_Impl->Arch.get();
		auto fd = arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), function));
		auto stack = arch->getStackSpace();
		if (!fd || !fd->isProcStarted() || !stack)
			return true;
		auto strip = [](Varnode* vn) {
			for (int i = 0; i < 8 && vn->isWritten() && (vn->getDef()->code() == CPUI_COPY || vn->getDef()->code() == CPUI_CAST); i++)
				vn = vn->getDef()->getIn(0);
			return vn;
		};
		auto bits = stack->getAddrSize() * 8;
		auto signedOffset = [&](uintb offset) {
			auto value = (int64_t)offset;
			if (bits < 64 && (value & (1LL << (bits - 1))))
				value -= 1LL << bits;
			return value;
		};
		// (a name with its scope: "FLTMGR::FltRegisterFilter")
		auto named = [&](std::string const& name) {
			auto last = name.rfind("::");
			return (last == std::string::npos ? name : name.substr(last + 2)) == callee;
		};
		for (int4 c = 0; c < fd->numCalls(); c++) {
			auto fc = fd->getCallSpecs(c);
			auto op = fc->getOp();
			if (!op || op->isDead() || op->numInput() <= argument)
				continue;
			auto target = fc->getFuncdata();
			if (!named(fc->getName()) && !(target && named(target->getName())))
				continue;
			// what a value is: a constant (an address: PTRSUB(0, address)), or an address on the stack (of the base of the
			// stack, as an offset from 'base')
			auto valueOf = [&](Varnode* v, int64_t base, uint64_t& value, bool& onStack) {
				onStack = false;
				for (int i = 0; i < 8; i++) {
					if (v->isConstant()) {
						value = v->getOffset();
						return true;
					}
					if (!v->isWritten())
						return false;
					auto d = v->getDef();
					if (d->code() == CPUI_COPY || d->code() == CPUI_CAST) {
						v = d->getIn(0);
						continue;
					}
					if (d->numInput() != 2 || !d->getIn(1)->isConstant() || (d->code() != CPUI_PTRSUB && d->code() != CPUI_INT_ADD))
						return false;
					if (d->code() == CPUI_PTRSUB && d->getIn(0)->isConstant() && d->getIn(0)->getOffset() == 0) {
						value = d->getIn(1)->getOffset();
						return true;
					}
					if (d->getIn(0)->isSpacebase()) {
						value = (uint64_t)(signedOffset(d->getIn(1)->getOffset()) - base);
						onStack = true;
						return true;
					}
					return false;
				}
				return false;
			};
			CallArgument result;
			uint64_t value;
			bool onStack;
			if (!valueOf(op->getIn(argument), 0, value, onStack))
				continue;
			if (!onStack) {
				result.Constant = true;
				result.Value = value;
			}
			else {
				// on the stack: the variables near it given values (the structure, and what it points to there)
				auto base = (int64_t)value;
				for (auto it = fd->beginLoc(stack); it != fd->endLoc(stack); ++it) {
					auto field = *it;
					if (!field->isWritten())
						continue;
					auto offset = signedOffset(field->getAddr().getOffset()) - base;
					if (offset >= -0x1000 && offset < 0x1000 && valueOf(field, base, value, onStack))
						result.Fields.push_back({ offset, (uint32_t)field->getSize(), value, onStack });
				}
			}
			arguments.push_back(std::move(result));
		}
		return true;
	}
	catch (LowlevelError const& e) {
		error = e.explain;
		return false;
	}
}

void GhidraDecompiler::AddDriver(DriverRoutines const& routines) {
	auto arch = m_Impl->Arch.get();
	if (!arch || routines.Entries.empty())
		return;
	try {
		auto types = arch->types;
		auto space = arch->getDefaultDataSpace();
		int4 p = space->getAddrSize();
		bool wide = p == 8;
		auto off = [&](int4 x64, int4 x86) { return wide ? x64 : x86; };
		auto pointerTo = [&](Datatype* t) { return types->getTypePointer(p, t, space->getWordSize()); };
		auto pointer = pointerTo(types->getBase(1, TYPE_UNKNOWN));
		auto code = pointerTo(types->getTypeCode());
		auto i8 = types->getBase(1, TYPE_INT), u8 = types->getBase(1, TYPE_UINT), i16 = types->getBase(2, TYPE_INT),
			u16 = types->getBase(2, TYPE_UINT), i32 = types->getBase(4, TYPE_INT), u32 = types->getBase(4, TYPE_UINT);
		auto ptrInt = types->getBase(p, TYPE_UINT);
		auto bytes = [&](int4 n) { return types->getTypeArray(n, types->getBase(1, TYPE_UNKNOWN)); };
		// (the structures are made first, then their fields: they point to each other)
		std::vector<std::pair<Datatype*, std::function<void()>>> pending;
		auto make = [&](std::string const& name, bool isUnion, int4 size, std::vector<Impl::Member> const& fields) {
			Datatype* t = types->findByName(name);
			if (!t)
				t = isUnion ? (Datatype*)types->getTypeUnion(name) : (Datatype*)types->getTypeStruct(name);
			if (t->isIncomplete())
				m_Impl->DefineFields(t, isUnion ? "union" : "struct", (uint32_t)size, p, fields);
			return t;
		};
		auto stub = [&](std::string const& name) -> Datatype* {
			if (auto t = types->findByName(name))
				return t;
			return types->getTypeStruct(name);
		};
		auto driverObject = stub("DRIVER_OBJECT"), deviceObject = stub("DEVICE_OBJECT"), irp = stub("IRP"),
			stackLocation = stub("IO_STACK_LOCATION");
		auto voidPointer = pointerTo(types->getTypeVoid());
		pointer = voidPointer;
		// the operations (of an IRP, of the filter manager: those of its own are negative, as a UCHAR)
		static char const* const majorNames[28] = {
			"IRP_MJ_CREATE", "IRP_MJ_CREATE_NAMED_PIPE", "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_QUERY_INFORMATION",
			"IRP_MJ_SET_INFORMATION", "IRP_MJ_QUERY_EA", "IRP_MJ_SET_EA", "IRP_MJ_FLUSH_BUFFERS", "IRP_MJ_QUERY_VOLUME_INFORMATION",
			"IRP_MJ_SET_VOLUME_INFORMATION", "IRP_MJ_DIRECTORY_CONTROL", "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CONTROL",
			"IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_SHUTDOWN", "IRP_MJ_LOCK_CONTROL", "IRP_MJ_CLEANUP", "IRP_MJ_CREATE_MAILSLOT",
			"IRP_MJ_QUERY_SECURITY", "IRP_MJ_SET_SECURITY", "IRP_MJ_POWER", "IRP_MJ_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CHANGE",
			"IRP_MJ_QUERY_QUOTA", "IRP_MJ_SET_QUOTA", "IRP_MJ_PNP",
		};
		std::vector<std::pair<std::string, uint64_t>> majorValues;
		for (uint64_t i = 0; i < 28; i++)
			majorValues.emplace_back(majorNames[i], i);
		for (auto [name, value] : std::initializer_list<std::pair<char const*, uint64_t>>{
			{ "IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION", 0xFF }, { "IRP_MJ_RELEASE_FOR_SECTION_SYNCHRONIZATION", 0xFE },
			{ "IRP_MJ_ACQUIRE_FOR_MOD_WRITE", 0xFD }, { "IRP_MJ_RELEASE_FOR_MOD_WRITE", 0xFC }, { "IRP_MJ_ACQUIRE_FOR_CC_FLUSH", 0xFB },
			{ "IRP_MJ_RELEASE_FOR_CC_FLUSH", 0xFA }, { "IRP_MJ_QUERY_OPEN", 0xF9 }, { "IRP_MJ_FAST_IO_CHECK_IF_POSSIBLE", 0xF3 },
			{ "IRP_MJ_NETWORK_QUERY_OPEN", 0xF2 }, { "IRP_MJ_MDL_READ", 0xF1 }, { "IRP_MJ_MDL_READ_COMPLETE", 0xF0 },
			{ "IRP_MJ_PREPARE_MDL_WRITE", 0xEF }, { "IRP_MJ_MDL_WRITE_COMPLETE", 0xEE }, { "IRP_MJ_VOLUME_MOUNT", 0xED },
			{ "IRP_MJ_VOLUME_DISMOUNT", 0xEC } })
			majorValues.emplace_back(name, value);
		auto major = types->findByName("MAJOR_FUNCTION");
		if (!major)
			major = m_Impl->DefineEnum("MAJOR_FUNCTION", 1, false, majorValues);
		if (!major)
			major = u8;
		std::string error;
		auto name = m_Impl->ParseType("UNICODE_STRING", error);
		if (!name || name->getSize() != 2 * p)
			name = bytes(2 * p);

		auto extension = make("DRIVER_EXTENSION", false, off(0x28, 0x14), {
			{ "DriverObject", 0, pointerTo(driverObject) }, { "AddDevice", p, code }, { "Count", 2 * p, u32 },
			{ "ServiceKeyName", off(0x18, 0xC), name } });
		make("DRIVER_OBJECT", false, off(0x70, 0x38) + 28 * p, {
			{ "Type", 0, i16 }, { "Size", 2, i16 }, { "DeviceObject", off(8, 4), pointerTo(deviceObject) }, { "Flags", off(0x10, 8), u32 },
			{ "DriverStart", off(0x18, 0xC), pointer }, { "DriverSize", off(0x20, 0x10), u32 },
			{ "DriverSection", off(0x28, 0x14), pointer }, { "DriverExtension", off(0x30, 0x18), pointerTo(extension) },
			{ "DriverName", off(0x38, 0x1C), name }, { "HardwareDatabase", off(0x48, 0x24), pointer },
			{ "FastIoDispatch", off(0x50, 0x28), pointer }, { "DriverInit", off(0x58, 0x2C), code },
			{ "DriverStartIo", off(0x60, 0x30), code }, { "DriverUnload", off(0x68, 0x34), code },
			{ "MajorFunction", off(0x70, 0x38), types->getTypeArray(28, code) } });
		make("DEVICE_OBJECT", false, off(0x150, 0xB8), {
			{ "Type", 0, i16 }, { "Size", 2, u16 }, { "ReferenceCount", 4, i32 }, { "DriverObject", 8, pointerTo(driverObject) },
			{ "NextDevice", off(0x10, 0xC), pointerTo(deviceObject) }, { "AttachedDevice", off(0x18, 0x10), pointerTo(deviceObject) },
			{ "CurrentIrp", off(0x20, 0x14), pointerTo(irp) }, { "Timer", off(0x28, 0x18), pointer }, { "Flags", off(0x30, 0x1C), u32 },
			{ "Characteristics", off(0x34, 0x20), u32 }, { "Vpb", off(0x38, 0x24), pointer },
			{ "DeviceExtension", off(0x40, 0x28), pointer }, { "DeviceType", off(0x48, 0x2C), u32 }, { "StackSize", off(0x4C, 0x30), i8 } });
		auto ntstatus = m_Impl->ParseType("NTSTATUS", error);
		if (!ntstatus || ntstatus->getSize() != 4)
			ntstatus = i32;
		auto status = make("IO_STATUS_BLOCK", false, 2 * p, { { "Status", 0, ntstatus }, { "Information", p, ptrInt } });
		auto control = make("IO_STACK_LOCATION_DEVICE_IO_CONTROL", false, 4 * p, {
			{ "OutputBufferLength", 0, u32 }, { "InputBufferLength", p, u32 }, { "IoControlCode", 2 * p, u32 },
			{ "Type3InputBuffer", 3 * p, pointer } });
		auto readWrite = make("IO_STACK_LOCATION_READ_WRITE", false, off(0x18, 0x10), {
			{ "Length", 0, u32 }, { "Key", p, u32 }, { "ByteOffset", off(0x10, 8), types->getBase(8, TYPE_INT) } });
		auto create = make("IO_STACK_LOCATION_CREATE", false, 4 * p, {
			{ "SecurityContext", 0, pointer }, { "Options", p, u32 }, { "FileAttributes", 2 * p, u16 }, { "ShareAccess", 2 * p + 2, u16 },
			{ "EaLength", 3 * p, u32 } });
		auto others = make("IO_STACK_LOCATION_OTHERS", false, 4 * p, {
			{ "Argument1", 0, pointer }, { "Argument2", p, pointer }, { "Argument3", 2 * p, pointer }, { "Argument4", 3 * p, pointer } });
		auto parameters = make("IO_STACK_LOCATION_PARAMETERS", true, 4 * p, {
			{ "DeviceIoControl", 0, control }, { "Read", 0, readWrite }, { "Write", 0, readWrite }, { "Create", 0, create },
			{ "Others", 0, others } });
		make("IO_STACK_LOCATION", false, off(0x48, 0x24), {
			{ "MajorFunction", 0, major }, { "MinorFunction", 1, u8 }, { "Flags", 2, u8 }, { "Control", 3, u8 },
			{ "Parameters", p, parameters }, { "DeviceObject", off(0x28, 0x14), pointerTo(deviceObject) },
			{ "FileObject", off(0x30, 0x18), pointer }, { "CompletionRoutine", off(0x38, 0x1C), code }, { "Context", off(0x40, 0x20), pointer } });
		auto associated = make("IRP_ASSOCIATED_IRP", true, p, {
			{ "SystemBuffer", 0, pointer }, { "MasterIrp", 0, pointerTo(irp) }, { "IrpCount", 0, i32 } });
		auto overlay = make("IRP_TAIL_OVERLAY", false, off(0x58, 0x2C), {
			{ "DriverContext", 0, types->getTypeArray(4, pointer) }, { "Thread", 4 * p, pointer }, { "AuxiliaryBuffer", 5 * p, pointer },
			{ "ListEntry", 6 * p, bytes(2 * p) }, { "CurrentStackLocation", 8 * p, pointerTo(stackLocation) },
			{ "OriginalFileObject", 9 * p, pointer } });
		auto tail = make("IRP_TAIL", true, off(0x58, 0x30), { { "Overlay", 0, overlay } });
		make("IRP", false, off(0xD0, 0x70), {
			{ "Type", 0, i16 }, { "Size", 2, u16 }, { "MdlAddress", p, pointer }, { "Flags", 2 * p, u32 },
			{ "AssociatedIrp", off(0x18, 0xC), associated }, { "ThreadListEntry", off(0x20, 0x10), bytes(2 * p) },
			{ "IoStatus", off(0x30, 0x18), status }, { "RequestorMode", off(0x40, 0x20), i8 }, { "PendingReturned", off(0x41, 0x21), u8 },
			{ "StackCount", off(0x42, 0x22), i8 }, { "CurrentLocation", off(0x43, 0x23), i8 }, { "Cancel", off(0x44, 0x24), u8 },
			{ "CancelIrql", off(0x45, 0x25), u8 }, { "ApcEnvironment", off(0x46, 0x26), i8 }, { "AllocationFlags", off(0x47, 0x27), u8 },
			{ "UserIosb", off(0x48, 0x28), pointerTo(status) }, { "UserEvent", off(0x50, 0x2C), pointer },
			{ "Overlay", off(0x58, 0x30), bytes(2 * p) }, { "CancelRoutine", off(0x68, 0x38), code },
			{ "UserBuffer", off(0x70, 0x3C), pointer }, { "Tail", off(0x78, 0x40), tail } });

		// a minifilter's: FLT_CALLBACK_DATA, FLT_IO_PARAMETER_BLOCK and its FLT_PARAMETERS (those it has most), FLT_RELATED_OBJECTS
		auto i64 = types->getBase(8, TYPE_INT);
		auto fltCreate = make("FLT_PARAMETERS_CREATE", false, 6 * p, {
			{ "SecurityContext", 0, pointer }, { "Options", p, u32 }, { "FileAttributes", 2 * p, u16 }, { "ShareAccess", 2 * p + 2, u16 },
			{ "EaLength", 3 * p, u32 }, { "EaBuffer", 4 * p, pointer } });
		auto fltRead = make("FLT_PARAMETERS_READ", false, off(0x28, 0x18), {
			{ "Length", 0, u32 }, { "Key", p, u32 }, { "ByteOffset", 2 * p, i64 }, { "ReadBuffer", off(0x18, 0x10), pointer },
			{ "MdlAddress", off(0x20, 0x14), pointer } });
		auto fltWrite = make("FLT_PARAMETERS_WRITE", false, off(0x28, 0x18), {
			{ "Length", 0, u32 }, { "Key", p, u32 }, { "ByteOffset", 2 * p, i64 }, { "WriteBuffer", off(0x18, 0x10), pointer },
			{ "MdlAddress", off(0x20, 0x14), pointer } });
		auto fltQuery = make("FLT_PARAMETERS_QUERY_FILE_INFORMATION", false, 3 * p, {
			{ "Length", 0, u32 }, { "FileInformationClass", p, u32 }, { "InfoBuffer", 2 * p, pointer } });
		auto fltSet = make("FLT_PARAMETERS_SET_FILE_INFORMATION", false, 5 * p, {
			{ "Length", 0, u32 }, { "FileInformationClass", p, u32 }, { "ParentOfTarget", 2 * p, pointer },
			{ "ReplaceIfExists", 3 * p, u8 }, { "InfoBuffer", 4 * p, pointer } });
		auto fltControl = make("FLT_PARAMETERS_DEVICE_IO_CONTROL", false, 6 * p, {
			{ "OutputBufferLength", 0, u32 }, { "InputBufferLength", p, u32 }, { "IoControlCode", 2 * p, u32 },
			{ "InputBuffer", 3 * p, pointer }, { "OutputBuffer", 4 * p, pointer } });
		auto fltOthers = make("FLT_PARAMETERS_OTHERS", false, 6 * p, {
			{ "Argument1", 0, pointer }, { "Argument2", p, pointer }, { "Argument3", 2 * p, pointer }, { "Argument4", 3 * p, pointer },
			{ "Argument5", 4 * p, pointer }, { "Argument6", 5 * p, i64 } });
		auto fltParameters = make("FLT_PARAMETERS", true, 6 * p + (wide ? 0 : 4), {
			{ "Create", 0, fltCreate }, { "Read", 0, fltRead }, { "Write", 0, fltWrite }, { "QueryFileInformation", 0, fltQuery },
			{ "SetFileInformation", 0, fltSet }, { "DeviceIoControl", 0, fltControl }, { "Others", 0, fltOthers } });
		auto iopb = make("FLT_IO_PARAMETER_BLOCK", false, off(0x18, 0x10) + 6 * p + (wide ? 0 : 4), {
			{ "IrpFlags", 0, u32 }, { "MajorFunction", 4, major }, { "MinorFunction", 5, u8 }, { "OperationFlags", 6, u8 },
			{ "TargetFileObject", 8, pointer }, { "TargetInstance", off(0x10, 0xC), pointer }, { "Parameters", off(0x18, 0x10), fltParameters } });
		auto callbackData = make("FLT_CALLBACK_DATA", false, off(0x58, 0x2C), {
			{ "Flags", 0, u32 }, { "Thread", p, pointer }, { "Iopb", 2 * p, pointerTo(iopb) }, { "IoStatus", off(0x18, 0xC), status },
			{ "TagData", off(0x28, 0x14), pointer }, { "FilterContext", off(0x30, 0x18), types->getTypeArray(4, pointer) },
			{ "RequestorMode", off(0x50, 0x28), i8 } });
		auto relatedObjects = make("FLT_RELATED_OBJECTS", false, off(0x30, 0x18), {
			{ "Size", 0, u16 }, { "TransactionContext", 2, u16 }, { "Filter", p, pointer }, { "Volume", 2 * p, pointer },
			{ "Instance", 3 * p, pointer }, { "FileObject", 4 * p, pointer }, { "Transaction", 5 * p, pointer } });
		auto preStatus = types->findByName("FLT_PREOP_CALLBACK_STATUS");
		if (!preStatus)
			preStatus = m_Impl->DefineEnum("FLT_PREOP_CALLBACK_STATUS", 4, true, {
				{ "FLT_PREOP_SUCCESS_WITH_CALLBACK", 0 }, { "FLT_PREOP_SUCCESS_NO_CALLBACK", 1 }, { "FLT_PREOP_PENDING", 2 },
				{ "FLT_PREOP_DISALLOW_FASTIO", 3 }, { "FLT_PREOP_COMPLETE", 4 }, { "FLT_PREOP_SYNCHRONIZE", 5 },
				{ "FLT_PREOP_DISALLOW_FSFILTER_IO", 6 } });
		auto postStatus = types->findByName("FLT_POSTOP_CALLBACK_STATUS");
		if (!postStatus)
			postStatus = m_Impl->DefineEnum("FLT_POSTOP_CALLBACK_STATUS", 4, true, {
				{ "FLT_POSTOP_FINISHED_PROCESSING", 0 }, { "FLT_POSTOP_MORE_PROCESSING_REQUIRED", 1 }, { "FLT_POSTOP_DISALLOW_FSFILTER_IO", 2 } });
		m_Impl->CallbackData = callbackData;
		m_Impl->RelatedObjects = relatedObjects;
		m_Impl->PreStatus = preStatus ? preStatus : i32;
		m_Impl->PostStatus = postStatus ? postStatus : i32;

		m_Impl->Driver = true;
		m_Impl->DriverObject = driverObject;
		m_Impl->DeviceObject = deviceObject;
		m_Impl->Irp = irp;
		using Kind = Impl::DriverRoutine;
		for (auto [list, kind] : { std::pair{ &routines.Entries, Kind::Entry }, std::pair{ &routines.Unload, Kind::Unload },
			std::pair{ &routines.Dispatch, Kind::Dispatch }, std::pair{ &routines.StartIo, Kind::StartIo },
			std::pair{ &routines.AddDevice, Kind::AddDevice }, std::pair{ &routines.PreOperation, Kind::PreOperation },
			std::pair{ &routines.PostOperation, Kind::PostOperation }, std::pair{ &routines.FilterUnload, Kind::FilterUnload },
			std::pair{ &routines.InstanceSetup, Kind::InstanceSetup }, std::pair{ &routines.InstanceQueryTeardown, Kind::InstanceQueryTeardown },
			std::pair{ &routines.InstanceTeardown, Kind::InstanceTeardown } })
			for (auto address : *list)
				m_Impl->DriverRoutines.try_emplace(address, kind);
	}
	catch (LowlevelError const&) {
	}
}

void GhidraDecompiler::AddConstantNote(uint64_t value, std::string const& note) {
	if (!note.empty())
		m_Impl->ConstantNotes[value] = note;
}

namespace {
	// "WDFDEVICE Device, ULONG Flags": the types and names
	std::vector<std::pair<std::string, std::string>> WdfParameters(std::string const& text) {
		std::vector<std::pair<std::string, std::string>> parameters;
		size_t start = 0;
		while (start < text.size()) {
			auto end = text.find(", ", start);
			auto parameter = text.substr(start, end == std::string::npos ? std::string::npos : end - start);
			auto space = parameter.rfind(' ');
			if (parameter == "...")
				parameters.emplace_back(parameter, std::string());
			else if (space != std::string::npos)
				parameters.emplace_back(parameter.substr(0, space), parameter.substr(space + 1));
			if (end == std::string::npos)
				break;
			start = end + 2;
		}
		return parameters;
	}
}

Datatype* GhidraDecompiler::Impl::WdfType(std::string text) {
	auto types = Arch->types;
	auto space = Arch->getDefaultDataSpace();
	int4 p = space->getAddrSize();
	auto pointerTo = [&](Datatype* t) { return types->getTypePointer(p, t, space->getWordSize()); };
	if (StartsWith(text, "CONST "))
		text = text.substr(6);
	while (!text.empty() && text.back() == ' ')
		text.pop_back();
	if (!text.empty() && text.back() == '*')
		return pointerTo(WdfType(text.substr(0, text.size() - 1)));
	if (auto it = WdfTypes.find(text); it != WdfTypes.end())
		return it->second;
	// a name for a type (the symbols' type of the name, if they have it)
	auto alias = [&](Datatype* target) -> Datatype* {
		if (auto known = types->findByName(text); known && known->getSize() == target->getSize())
			return known;
		try {
			return types->getTypedef(target, text, 0, 0);
		}
		catch (LowlevelError const&) {
			return target;
		}
	};
	static std::unordered_map<std::string, std::pair<int4, type_metatype>> const integers = {
		{ "BOOLEAN", { 1, TYPE_UINT } }, { "UCHAR", { 1, TYPE_UINT } }, { "BYTE", { 1, TYPE_UINT } }, { "CCHAR", { 1, TYPE_INT } },
		{ "KPROCESSOR_MODE", { 1, TYPE_INT } }, { "USHORT", { 2, TYPE_UINT } }, { "ULONG", { 4, TYPE_UINT } }, { "LONG", { 4, TYPE_INT } },
		{ "ACCESS_MASK", { 4, TYPE_UINT } }, { "LCID", { 4, TYPE_UINT } }, { "DEVPROPTYPE", { 4, TYPE_UINT } },
		{ "DEVICE_TYPE", { 4, TYPE_UINT } }, { "LONGLONG", { 8, TYPE_INT } }, { "ULONGLONG", { 8, TYPE_UINT } },
		{ "PHYSICAL_ADDRESS", { 8, TYPE_INT } }, { "ULONG_PTR", { 0, TYPE_UINT } }, { "size_t", { 0, TYPE_UINT } },
		{ "KAFFINITY", { 0, TYPE_UINT } },
	};
	auto voidPointer = pointerTo(types->getTypeVoid());
	Datatype* result = nullptr;
	std::string error;
	if (text == "VOID" || text.empty())
		result = types->getTypeVoid();
	else if (text == "NTSTATUS") {
		// (of the symbols, or of Windows; otherwise a name for an int, which a synonym of ParseType's is not)
		result = ParseType(text, error);
		if (!result || result->getSize() != 4 || result->getName() != text)
			result = alias(types->getBase(4, TYPE_INT));
	}
	else if (auto integer = integers.find(text); integer != integers.end())
		result = alias(types->getBase(integer->second.first ? integer->second.first : p, integer->second.second));
	else if (text == "PVOID")
		result = voidPointer;
	else if (text == "PCWSTR" || text == "PWSTR")
		result = pointerTo(types->getTypeChar(2));
	else if (text == "PCCH" || text == "LPCSTR" || text == "PCSTR")
		result = pointerTo(types->getTypeChar(1));
	else if (text == "GUID" || text == "UNICODE_STRING") {
		result = ParseType(text, error);
		if (!result)
			result = types->getTypeArray(text == "GUID" ? 16 : 2 * p, types->getBase(1, TYPE_UNKNOWN));
	}
	else if (text == "LPCGUID")
		result = pointerTo(WdfType("GUID"));
	else if (text == "PUNICODE_STRING" || text == "PCUNICODE_STRING")
		result = pointerTo(WdfType("UNICODE_STRING"));
	else if (text == "PDRIVER_OBJECT" && DriverObject)
		result = pointerTo(DriverObject);
	else if (text == "PDEVICE_OBJECT" && DeviceObject)
		result = pointerTo(DeviceObject);
	else if (text == "PIRP" && Irp)
		result = pointerTo(Irp);
	else if (StartsWith(text, "PFN_"))
		result = pointerTo(types->getTypeCode());	// (one whose prototype is not known)
	else if (text.size() > 1 && text[0] == 'P') {
		// a pointer to a type of the framework ("PWDF_DRIVER_CONFIG", "PCWDF_OBJECT_CONTEXT_TYPE_INFO") or to one of those
		// ("PULONG"); to what is not known here, a name for a pointer
		for (auto skip : { 2, 1 }) {
			auto target = text.substr(skip);
			if (skip == 2 && text[1] != 'C')
				continue;
			if (WdfTypes.find(target) != WdfTypes.end() || integers.find(target) != integers.end()) {
				result = pointerTo(WdfType(target));
				break;
			}
		}
		if (!result)
			result = alias(voidPointer);
	}
	else if (StartsWith(text, "WDF") && text.find('_') == std::string::npos)
		result = alias(voidPointer);		// a handle (WDFDEVICE)
	else if (text.size() > 7 && text.compare(text.size() - 7, 7, "_HANDLE") == 0)
		result = alias(voidPointer);
	else
		result = alias(types->getBase(4, TYPE_INT));	// an enumeration
	WdfTypes[text] = result;
	return result;
}

PrototypePieces GhidraDecompiler::Impl::WdfPrototype(std::string const& result, std::string const& parameters, bool globals, bool fastcall) {
	PrototypePieces pieces;
	pieces.model = nullptr;
	if (Arch->getDefaultDataSpace()->getAddrSize() == 4)
		pieces.model = Arch->getModel(fastcall ? "__fastcall" : "__stdcall");
	if (!pieces.model)
		pieces.model = Arch->defaultfp;
	pieces.outtype = WdfType(result);
	pieces.firstVarArgSlot = -1;
	if (globals) {
		pieces.intypes.push_back(WdfType("PWDF_DRIVER_GLOBALS"));
		pieces.innames.push_back("DriverGlobals");
	}
	for (auto const& [type, name] : WdfParameters(parameters)) {
		if (type == "...") {
			pieces.firstVarArgSlot = (int4)pieces.intypes.size();
			break;
		}
		// (a callback, of a function of the framework: a pointer to code; a function's type that has another's is not read
		// back as it is written)
		pieces.intypes.push_back(globals && StartsWith(type, "PFN_") ?
			Arch->types->getTypePointer(Arch->getDefaultDataSpace()->getAddrSize(), Arch->types->getTypeCode(), Arch->getDefaultDataSpace()->getWordSize()) :
			WdfType(type));
		pieces.innames.push_back(name);
	}
	return pieces;
}

namespace {
	bool IsWordChar(char c) {
		return isalnum((unsigned char)c) || c == '_' || c == '$' || c == '`' || c == '\'';
	}

	// the declarations of LibraryPrototypes.h, by the names of their functions
	std::unordered_map<std::string, char const*> const& LibraryDeclarations() {
		static auto const declarations = [] {
			std::unordered_map<std::string, char const*> map;
			for (auto declaration : LibraryPrototypes::Declarations) {
				std::string_view text(declaration);
				// (after "__declspec(noreturn) ")
				auto end = text.find('(', text.substr(0, 11) == "__declspec(" ? text.find(')') + 1 : 0);
				while (end > 0 && text[end - 1] == ' ')
					end--;
				auto start = end;
				while (start > 0 && IsWordChar(text[start - 1]))
					start--;
				map.emplace(std::string(text.substr(start, end - start)), declaration);
			}
			return map;
		}();
		return declarations;
	}

	// The declaration of a C function of the libraries by its name, as x86 decorates it too ("_memset"; "_RtlFoo@8" of
	// __stdcall, "@__security_check_cookie@4" of __fastcall: its convention is then the decoration's)
	char const* LibraryDeclaration(std::string name, bool x86, std::string& convention) {
		auto const& declarations = LibraryDeclarations();
		if (x86) {
			auto at = name.rfind('@');
			bool sized = at != std::string::npos && at > 0 && at + 1 < name.size() &&
				name.find_first_not_of("0123456789", at + 1) == std::string::npos;
			if (!name.empty() && name[0] == '@' && sized) {
				convention = "__fastcall";
				name = name.substr(1, at - 1);
			}
			else if (sized) {
				convention = "__stdcall";
				name = name.substr(0, at);
				if (!name.empty() && name[0] == '_')
					name = name.substr(1);
			}
			else if (name.size() > 1 && name[0] == '_')
				if (auto it = declarations.find(name.substr(1)); it != declarations.end())
					return it->second;
		}
		auto it = declarations.find(name);
		return it == declarations.end() ? nullptr : it->second;
	}

	// a parameter list's parameters: at its commas (not those of templates or of the parameters of pointers to functions)
	std::vector<std::string> SplitParameters(std::string const& text) {
		std::vector<std::string> parameters;
		int depth = 0;
		size_t start = 0;
		for (size_t i = 0; i <= text.size(); i++) {
			auto c = i < text.size() ? text[i] : ',';
			if (c == '<' || c == '(' || c == '[')
				depth++;
			else if (c == '>' || c == ')' || c == ']')
				depth--;
			else if (c == ',' && depth == 0) {
				parameters.push_back(Trim(text.substr(start, i - start)));
				start = i + 1;
			}
		}
		return parameters;
	}

	bool IsTypeKeyword(std::string const& word) {
		static std::unordered_set<std::string> const keywords = { "const", "volatile", "void", "bool", "char", "wchar_t", "char8_t",
			"char16_t", "char32_t", "short", "int", "long", "float", "double", "signed", "unsigned", "__int8", "__int16", "__int32",
			"__int64", "__ptr64", "__ptr32", "__unaligned", "__restrict", "__w64", "class", "struct", "union", "enum" };
		return keywords.count(word) != 0;
	}

	// A parameter's name ("Size" of "size_t Size", "CompareFunction" of "int (__cdecl * CompareFunction)(...)"), taken out of
	// its text; empty if it has none (an undecorated name's parameters have none)
	std::string ParameterName(std::string& parameter) {
		auto open = parameter.find('(');
		if (open != std::string::npos) {
			// (a pointer to a function: its name is in its first parentheses)
			auto close = parameter.find(')', open);
			if (close == std::string::npos)
				return {};
			auto end = close;
			while (end > open && parameter[end - 1] == ' ')
				end--;
			auto start = end;
			while (start > open && IsWordChar(parameter[start - 1]))
				start--;
			auto name = parameter.substr(start, end - start);
			if (name.empty() || IsTypeKeyword(name) || StartsWith(name, "__"))
				return {};
			parameter.erase(start, end - start);
			return name;
		}
		auto end = parameter.size();
		auto start = end;
		while (start > 0 && IsWordChar(parameter[start - 1]))
			start--;
		if (start == end || start == 0)
			return {};
		auto before = parameter[start - 1];
		auto name = parameter.substr(start);
		if ((before != ' ' && before != '*' && before != '&') || IsTypeKeyword(name) || isdigit((unsigned char)name[0]))
			return {};
		auto rest = Trim(parameter.substr(0, start));
		// ("struct X", "unsigned X" are types)
		auto space = rest.find_last_of(' ');
		auto last = space == std::string::npos ? rest : rest.substr(space + 1);
		if (last == "class" || last == "struct" || last == "union" || last == "enum" || last == "signed" || last == "unsigned")
			return {};
		parameter = rest;
		return name;
	}
}

Datatype* GhidraDecompiler::Impl::DeclaredType(std::string const& text, bool result) {
	auto types = Arch->types;
	auto space = Arch->getDefaultDataSpace();
	int4 p = space->getAddrSize();
	auto pointerTo = [&](Datatype* t) { return types->getTypePointer(p, t, space->getWordSize()); };
	auto codePointer = [&] { return pointerTo(types->getTypeCode()); };
	// its words (a qualified name with its template's arguments is one), and its pointers and references
	std::vector<std::string> words;
	int pointers = 0;
	for (size_t i = 0; i < text.size(); ) {
		auto c = text[i];
		if (c == ' ' || c == '\t') {
			i++;
			continue;
		}
		if (c == '*' || c == '&') {
			pointers++;
			i += c == '&' && i + 1 < text.size() && text[i + 1] == '&' ? 2 : 1;
			continue;
		}
		if (c == '(') {
			// a pointer to a function ("void (__cdecl *)(int)"), or a reference to an array ("char const (&)[4]")
			auto close = text.find(')', i);
			if (close == std::string::npos)
				return nullptr;
			auto after = text.find_first_not_of(' ', close + 1);
			return after != std::string::npos && text[after] == '(' ? codePointer() : pointerTo(types->getTypeVoid());
		}
		if (!IsWordChar(c) && c != ':')
			return nullptr;
		std::string word;
		int depth = 0;
		while (i < text.size() && (IsWordChar(text[i]) || text[i] == ':' || text[i] == '<' || depth > 0)) {
			if (text[i] == '<')
				depth++;
			else if (text[i] == '>')
				depth--;
			word += text[i++];
		}
		if (word == "const" || word == "volatile" || word == "__ptr64" || word == "__ptr32" || word == "__unaligned" ||
			word == "__restrict" || word == "__w64")
			continue;
		if (pointers)
			return nullptr;		// (a word after a pointer that is not a qualifier)
		words.push_back(word);
	}
	if (words.empty())
		return nullptr;
	// a name for a type (the symbols' type of the name, if they have it)
	auto alias = [&](Datatype* target, std::string const& name) -> Datatype* {
		if (auto known = types->findByName(name); known && known->getSize() == target->getSize())
			return known;
		try {
			return types->getTypedef(target, name, 0, 0);
		}
		catch (LowlevelError const&) {
			return target;
		}
	};
	Datatype* base = nullptr;
	std::string joined;
	for (auto const& word : words)
		joined += (joined.empty() ? "" : " ") + word;
	auto const& first = words[0];
	if (first == "class" || first == "struct" || first == "union") {
		// (a class the symbols or the run-time type information have; one by value whose size is not known is not one)
		auto name = words.size() == 2 ? words[1] : std::string();
		if (!name.empty() && name.find_first_of("<`") == std::string::npos)
			base = NamedType(name);
		if (base && base->getSize() <= 0)
			base = nullptr;
		if (!base) {
			if (!pointers)
				return nullptr;
			base = types->getTypeVoid();
		}
	}
	else if (first == "enum")
		base = types->getBase(4, TYPE_INT);
	else {
		// Windows' and elsewhere's (an ELF file's: Linux, of gcc's targets): wchar_t, wint_t of 4 bytes there, time_t of a
		// long's (a pointer's)
		bool windows = Target.find("windows") != std::string::npos;
		struct Alias {
			char const* Name;
			int4 Size;		// 0: of a pointer
			type_metatype Meta;
		};
		static Alias const aliases[] = { { "size_t", 0, TYPE_UINT }, { "rsize_t", 0, TYPE_UINT }, { "uintptr_t", 0, TYPE_UINT },
			{ "intptr_t", 0, TYPE_INT }, { "ptrdiff_t", 0, TYPE_INT }, { "errno_t", 4, TYPE_INT }, { "wctype_t", 2, TYPE_UINT },
			{ "__time64_t", 8, TYPE_INT }, { "EXCEPTION_DISPOSITION", 4, TYPE_INT },
			// POSIX's (of glibc: off_t, pthread_t and nfds_t are longs)
			{ "off_t", 0, TYPE_INT }, { "pid_t", 4, TYPE_INT }, { "uid_t", 4, TYPE_UINT }, { "gid_t", 4, TYPE_UINT },
			{ "mode_t", 4, TYPE_UINT }, { "socklen_t", 4, TYPE_UINT }, { "useconds_t", 4, TYPE_UINT }, { "clockid_t", 4, TYPE_INT },
			{ "nfds_t", 0, TYPE_UINT }, { "pthread_t", 0, TYPE_UINT } };
		for (auto const& a : aliases)
			if (joined == a.Name)
				base = alias(types->getBase(a.Size ? a.Size : p, a.Meta), a.Name);
		if (joined == "wint_t")
			base = alias(types->getBase(windows ? 2 : 4, TYPE_UINT), joined);
		else if (joined == "time_t")
			base = alias(types->getBase(windows ? 8 : p, TYPE_INT), joined);
		if (base)
			;
		else if (joined == "void") {
			if (!pointers && !result)
				return nullptr;
			base = types->getTypeVoid();
		}
		else if (joined == "va_list")
			base = alias(pointerTo(types->getTypeChar(1)), joined);
		else if (joined == "_locale_t")
			base = alias(pointerTo(types->getTypeVoid()), joined);
		else if (joined == "_PVFV" || joined == "_PIFV" || joined == "_onexit_t" || joined == "sighandler_t" || joined == "__sighandler_t")
			base = alias(codePointer(), joined);
		else if (joined == "FILE") {
			if (!pointers)
				return nullptr;
			base = types->getTypeVoid();
		}
		else if (joined == "bool")
			base = types->getBase(1, TYPE_BOOL);
		else if (joined == "char" || joined == "char8_t")
			base = types->getTypeChar(1);
		else if (joined == "wchar_t")
			base = types->getTypeChar(windows ? 2 : 4);
		else if (joined == "char16_t")
			base = types->getTypeChar(2);
		else if (joined == "char32_t")
			base = types->getTypeChar(4);
		else if (joined == "int" || joined == "signed int")
			base = types->getBase(4, TYPE_INT);
		else if (joined == "float")
			base = types->getBase(4, TYPE_FLOAT);
		else if (joined == "double" || joined == "long double")
			base = types->getBase(8, TYPE_FLOAT);
		else if (words.size() == 1 && isupper((unsigned char)first[0]) && first.find_first_of(":<") == std::string::npos)
			base = WdfType(first);		// a type of Windows ("NTSTATUS", "PDRIVER_OBJECT", "ULONG")
		else if (auto named = NamedType(joined); named && (named->getSize() > 0 || pointers))
			base = named;
		else if (pointers)
			base = types->getTypeVoid();	// (a pointer to what is not known)
		else
			return nullptr;
	}
	for (int i = 0; i < pointers; i++)
		base = pointerTo(base);
	if (!result && base->getSize() <= 0)
		return nullptr;
	return base;
}

bool GhidraDecompiler::Impl::DeclarationPieces(std::string const& declaration, PrototypePieces& pieces, std::string& error, bool* noReturn) {
	bool x86 = Arch->getDefaultDataSpace()->getAddrSize() == 4;
	auto text = Trim(declaration);
	std::string decorated;		// (the convention of an x86 decorated name)
	if (text.find('(') == std::string::npos) {
		auto known = LibraryDeclaration(text, x86, decorated);
		if (!known) {
			error = "the prototype of '" + text + "' is not known";
			return false;
		}
		text = known;
	}
	if (noReturn)
		*noReturn = false;
	if (StartsWith(text, "__declspec(noreturn) ")) {
		text = text.substr(21);
		if (noReturn)
			*noReturn = true;
	}
	auto notOne = [&] {
		error = "'" + declaration + "' is not a function's declaration";
		return false;
	};
	// what a member function has before its declaration: its access ("public: virtual"); a static one is as others are
	bool member = false;
	for (auto access : { "public: ", "protected: ", "private: " })
		if (StartsWith(text, access)) {
			member = true;
			text = text.substr(strlen(access));
		}
	if (StartsWith(text, "static ")) {
		member = false;
		text = text.substr(7);
	}
	if (StartsWith(text, "virtual "))
		text = text.substr(8);
	if (StartsWith(text, "[") || StartsWith(text, "extern "))
		return notOne();
	// the parameters: in the parentheses that end it (a member function has "const", "__ptr64" after them)
	auto close = text.rfind(')');
	size_t open = std::string::npos;
	if (close != std::string::npos)
		for (size_t i = close + 1, depth = 0; i-- > 0; ) {
			if (text[i] == ')')
				depth++;
			else if (text[i] == '(' && --depth == 0) {
				open = i;
				break;
			}
		}
	if (open == std::string::npos)
		return notOne();
	auto head = Trim(text.substr(0, open));
	// the calling convention: the last one (what returns a pointer to a function has another before it)
	size_t at = std::string::npos;
	std::string convention;
	for (auto c : { "__cdecl", "__stdcall", "__fastcall", "__thiscall", "__vectorcall", "__clrcall" })
		for (auto found = head.find(c); found != std::string::npos; found = head.find(c, found + 1))
			if (at == std::string::npos || found > at) {
				at = found;
				convention = c;
			}
	if (at == std::string::npos) {
		error = "'" + declaration + "' has no calling convention";
		return false;
	}
	auto name = Trim(head.substr(at + convention.size()));
	if (head.find('(') != std::string::npos) {
		error = "'" + declaration + "' returns a pointer to a function";
		return false;
	}
	if (!decorated.empty())
		convention = decorated;
	// (x64 and ARM64 have one convention; a member function's is __thiscall, unless it is variadic, __cdecl, or __stdcall)
	pieces.model = nullptr;
	if (member && (!x86 || convention == "__thiscall"))
		pieces.model = Arch->getModel("__thiscall");
	if (!pieces.model && x86)
		pieces.model = Arch->getModel(convention);
	if (!pieces.model)
		pieces.model = Arch->defaultfp;
	// the result: a constructor's is "this" (it has none in its declaration), a destructor's none
	auto space = Arch->getDefaultDataSpace();
	auto result = Trim(head.substr(0, at));
	if (result.empty())
		pieces.outtype = member && name.find('~') == std::string::npos ?
			(Datatype*)Arch->types->getTypePointer(space->getAddrSize(), Arch->types->getTypeVoid(), space->getWordSize()) : Arch->types->getTypeVoid();
	else if (!(pieces.outtype = DeclaredType(result, true))) {
		error = "the type '" + result + "' is not known (or it is returned by value)";
		return false;
	}
	pieces.intypes.clear();
	pieces.innames.clear();
	pieces.firstVarArgSlot = -1;
	if (member) {
		// "this": a pointer to its class (one the decompiler has; or to what is not known)
		auto scope = name.rfind("::");
		Datatype* type = scope == std::string::npos ? nullptr : DeclaredType("class " + name.substr(0, scope) + " *", false);
		pieces.intypes.push_back(type ? type : DeclaredType("void *", false));
		pieces.innames.push_back("this");
	}
	auto list = Trim(text.substr(open + 1, close - open - 1));
	if (list != "void" && !list.empty())
		for (auto parameter : SplitParameters(list)) {
			if (parameter == "...") {
				pieces.firstVarArgSlot = (int4)pieces.intypes.size();
				break;
			}
			auto parameterName = ParameterName(parameter);
			auto type = DeclaredType(parameter, false);
			if (!type) {
				error = "the type '" + parameter + "' is not known (or it is passed by value)";
				return false;
			}
			pieces.intypes.push_back(type);
			pieces.innames.push_back(parameterName);
		}
	return true;
}

bool GhidraDecompiler::Impl::ApplyDeclaration(Funcdata* fd) {
	if (!Declarations)
		return false;
	auto declaration = Declarations(fd->getAddress().getOffset());
	if (declaration.empty())
		return false;
	try {
		PrototypePieces pieces;
		std::string error;
		bool noReturn = false;
		if (!DeclarationPieces(declaration, pieces, error, &noReturn))
			return false;
		pieces.name = fd->getName();
		auto& proto = fd->getFuncProto();
		proto.setPieces(pieces);
		proto.setNoReturn(noReturn);
		proto.setInputLock(true);
		proto.setOutputLock(true);
		return true;
	}
	catch (LowlevelError const&) {
		return false;
	}
}

std::string GhidraDecompiler::DeclaredPrototype(std::string const& declaration, std::string& error) {
	if (!Open(error))
		return {};
	try {
		PrototypePieces pieces;
		if (!m_Impl->DeclarationPieces(declaration, pieces, error))
			return {};
		std::string text = Impl::TypeText(pieces.outtype) + " " + pieces.model->getName() + "(";
		for (size_t i = 0; i < pieces.intypes.size(); i++)
			text += (i ? ", " : "") + Impl::TypeText(pieces.intypes[i]) + (pieces.innames[i].empty() ? "" : " " + pieces.innames[i]);
		if (pieces.firstVarArgSlot >= 0)
			text += pieces.intypes.empty() ? "..." : ", ...";
		return text + ")";
	}
	catch (LowlevelError const& e) {
		error = e.explain;
		return {};
	}
}


int GhidraDecompiler::Impl::WdfIndex(Varnode* target) const {
	if (!WdfTable)
		return -1;
	auto space = Arch->getDefaultDataSpace();
	int4 p = space->getAddrSize();
	auto strip = [](Varnode* vn) {
		for (int i = 0; i < 8 && vn->isWritten() && (vn->getDef()->code() == CPUI_COPY || vn->getDef()->code() == CPUI_CAST); i++)
			vn = vn->getDef()->getIn(0);
		return vn;
	};
	// an entry of the table: its offset in it, if it is one
	auto entry = [&](uint64_t address) {
		auto count = std::min<uint64_t>(WdfCount ? WdfCount : std::size(Wdf::Functions), std::size(Wdf::Functions));
		if (address < WdfTable || (address - WdfTable) % p || (address - WdfTable) / p >= count)
			return -1;
		return (int)((address - WdfTable) / p);
	};
	// a constant address (PTRSUB(0, address))
	auto constant = [](Varnode* vn, uint64_t& value) {
		if (vn->isConstant()) {
			value = vn->getOffset();
			return true;
		}
		if (vn->isWritten() && vn->getDef()->code() == CPUI_PTRSUB && vn->getDef()->getIn(0)->isConstant() &&
			vn->getDef()->getIn(0)->getOffset() == 0 && vn->getDef()->getIn(1)->isConstant()) {
			value = vn->getDef()->getIn(1)->getOffset();
			return true;
		}
		return false;
	};
	target = strip(target);
	uint64_t value;
	// an array in the image (before KMDF 1.15): the global entry itself, or what is read at its address
	if (WdfArray && target->getSpace() == space && target->getSize() == p)
		return entry(target->getOffset());
	if (!target->isWritten() || target->getDef()->code() != CPUI_LOAD)
		return -1;
	auto address = strip(target->getDef()->getIn(1));
	uint64_t offset = 0;
	if (address->isWritten()) {
		auto def = address->getDef();
		if ((def->code() == CPUI_PTRSUB || def->code() == CPUI_INT_ADD) && def->getIn(1)->isConstant() &&
			!(def->code() == CPUI_PTRSUB && def->getIn(0)->isConstant())) {
			offset = def->getIn(1)->getOffset();
			address = strip(def->getIn(0));
		}
		else if (def->code() == CPUI_PTRADD && def->getIn(1)->isConstant() && def->getIn(2)->isConstant()) {
			offset = def->getIn(1)->getOffset() * def->getIn(2)->getOffset();
			address = strip(def->getIn(0));
		}
	}
	if (WdfArray)
		return constant(address, value) ? entry(value + offset) : -1;
	// a pointer to it (from 1.15): the global (where it is), or what is read from its address
	bool table = address->getSpace() == space && address->getOffset() == WdfTable && address->getSize() == p;
	if (!table && address->isWritten() && address->getDef()->code() == CPUI_LOAD)
		table = constant(strip(address->getDef()->getIn(1)), value) && value == WdfTable;
	return table ? entry(WdfTable + offset) : -1;
}

void GhidraDecompiler::AddFramework(uint64_t table, uint32_t count, uint64_t globals, bool array) {
	auto arch = m_Impl->Arch.get();
	if (!arch || !table)
		return;
	auto& impl = *m_Impl;
	try {
		auto types = arch->types;
		auto space = arch->getDefaultDataSpace();
		int4 p = space->getAddrSize();
		auto pointerTo = [&](Datatype* t) { return types->getTypePointer(p, t, space->getWordSize()); };
		impl.WdfTable = table;
		impl.WdfCount = count;
		impl.WdfArray = array;
		// (the functions of the table: those of its version)
		auto functionCount = std::min<size_t>(count ? count : std::size(Wdf::Functions), std::size(Wdf::Functions));
		// the structures first (what the callbacks' parameters point to), then the callbacks, then the structures' fields
		auto structure = [&](std::string const& name) {
			Datatype* t = types->findByName(name);
			if (!t)
				t = types->getTypeStruct(name);
			impl.WdfTypes[name] = t;
			return t;
		};
		for (auto const& s : Wdf::Structures)
			structure(s.Name);
		auto driverGlobals = structure("WDF_DRIVER_GLOBALS");
		// (a function's type without the names of its parameters: the types of the fields of structures are written and read
		// back, and the names are not)
		auto unnamed = [](PrototypePieces pieces) {
			for (auto& name : pieces.innames)
				name.clear();
			return pieces;
		};
		for (auto const& c : Wdf::Callbacks) {
			auto pieces = impl.WdfPrototype(c.Return, c.Parameters, false, false);
			impl.WdfTypes[c.Type] = pointerTo(types->getTypeCode(unnamed(pieces)));
			impl.WdfPrototypes[c.Type] = std::move(pieces);
		}
		// (as the compiler lays them out: each field at its alignment)
		for (auto const& s : Wdf::Structures) {
			std::vector<Impl::Member> members;
			std::vector<Impl::WdfField> callbacks;
			int4 offset = 0, alignment = 1;
			for (auto [type, name] : WdfParameters(s.Fields)) {
				int4 align = 0;
				if (StartsWith(type, "ALIGN8 "))
					type = type.substr(7), align = 8;
				auto t = impl.WdfType(type);
				if (!align)
					align = t->getMetatype() == TYPE_STRUCT || t->getMetatype() == TYPE_ARRAY ? std::max(1, t->getAlignment()) :
						std::max(1, std::min(t->getSize(), 8));
				offset = (offset + align - 1) / align * align;
				members.push_back({ name, offset, t });
				if (StartsWith(type, "PFN_"))
					callbacks.push_back({ offset, name, type });
				offset += t->getSize();
				alignment = std::max(alignment, align);
			}
			impl.WdfCallbackFields[s.Name] = std::move(callbacks);
			if (auto st = impl.WdfTypes[s.Name]; st->isIncomplete())
				impl.DefineFields(st, "struct", (uint32_t)((offset + alignment - 1) / alignment * alignment), alignment, members);
		}
		if (driverGlobals->isIncomplete())
			impl.DefineFields(driverGlobals, "struct", (uint32_t)(p + 48), p, {
				{ "Driver", 0, impl.WdfType("WDFDRIVER") }, { "DriverFlags", p, impl.WdfType("ULONG") },
				{ "DriverTag", p + 4, impl.WdfType("ULONG") }, { "DriverName", p + 8, types->getTypeArray(32, types->getTypeChar(1)) },
				{ "DisplaceDriverUnload", p + 40, impl.WdfType("BOOLEAN") } });
		// the table: a structure of the functions (of their prototypes, the globals first)
		auto functions = types->findByName("WDFFUNCTIONS");
		if (!functions) {
			functions = types->getTypeStruct("WDFFUNCTIONS");
			std::vector<Impl::Member> slots;
			for (size_t i = 0; i < functionCount; i++) {
				auto const& f = Wdf::Functions[i];
				auto code = *f.Return ? types->getTypeCode(unnamed(impl.WdfPrototype(f.Return, f.Parameters, true, f.Fastcall))) :
					types->getTypeCode();
				slots.push_back({ f.Name, (int4)(i * p), pointerTo(code) });
			}
			impl.DefineFields(functions, "struct", (uint32_t)(functionCount * p), p, slots);
		}
		// the globals, in the place of what is there
		auto place = [&](uint64_t address, std::string const& name, Datatype* type) {
			Address addr(space, address);
			auto global = arch->symboltab->getGlobalScope();
			if (auto entry = global->findAddr(addr, Address()); entry && entry->getAddr() == addr) {
				if (dynamic_cast<FunctionSymbol*>(entry->getSymbol()))
					return;
				global->removeSymbol(entry->getSymbol());
			}
			global->setAttribute(global->addSymbol(name, type, addr, Address())->getSymbol(), Varnode::namelock | Varnode::typelock);
		};
		// (WdfVersionBind sets them: they may be in a section of constants, whose values are not those of the file)
		arch->symboltab->clearPropertyRange(Varnode::readonly, Range(space, table, table + (array ? functionCount * p : p) - 1));
		if (globals)
			arch->symboltab->clearPropertyRange(Varnode::readonly, Range(space, globals, globals + p - 1));
		place(table, "WdfFunctions", array ? functions : pointerTo(functions));
		if (globals)
			place(globals, "WdfDriverGlobals", pointerTo(driverGlobals));
	}
	catch (LowlevelError const& e) {
		impl.Pending += "The framework's types: " + e.explain + "\n";
	}
	catch (DecoderError const& e) {
		impl.Pending += "The framework's types: " + e.explain + "\n";
	}
}

bool GhidraDecompiler::FrameworkCallbacks(uint64_t function, std::vector<FrameworkCallback>& callbacks, std::string& error,
	uint64_t* globals) {
	std::string code;
	if (!Decompile(function, {}, code, error))
		return false;
	try {
		auto arch = m_Impl->Arch.get();
		auto fd = arch->symboltab->getGlobalScope()->queryFunction(Address(arch->getDefaultCodeSpace(), function));
		auto stack = arch->getStackSpace();
		if (!fd || !fd->isProcStarted() || !stack || !m_Impl->WdfTable)
			return true;
		int4 p = arch->getDefaultDataSpace()->getAddrSize();
		auto bits = stack->getAddrSize() * 8;
		auto signedOffset = [&](uintb offset) {
			auto value = (int64_t)offset;
			if (bits < 64 && (value & (1LL << (bits - 1))))
				value -= 1LL << bits;
			return value;
		};
		// a constant (an address: PTRSUB(0, address)), or an address on the stack (as an offset from 'base')
		auto valueOf = [&](Varnode* v, int64_t base, uint64_t& value, bool& onStack) {
			onStack = false;
			for (int i = 0; i < 8; i++) {
				if (v->isConstant()) {
					value = v->getOffset();
					return true;
				}
				if (!v->isWritten())
					return false;
				auto d = v->getDef();
				if (d->code() == CPUI_COPY || d->code() == CPUI_CAST) {
					v = d->getIn(0);
					continue;
				}
				if (d->numInput() != 2 || !d->getIn(1)->isConstant() || (d->code() != CPUI_PTRSUB && d->code() != CPUI_INT_ADD))
					return false;
				if (d->code() == CPUI_PTRSUB && d->getIn(0)->isConstant() && d->getIn(0)->getOffset() == 0) {
					value = d->getIn(1)->getOffset();
					return true;
				}
				if (d->getIn(0)->isSpacebase()) {
					value = (uint64_t)(signedOffset(d->getIn(1)->getOffset()) - base);
					onStack = true;
					return true;
				}
				return false;
			}
			return false;
		};
		for (int4 c = 0; c < fd->numCalls(); c++) {
			auto op = fd->getCallSpecs(c)->getOp();
			if (!op || op->isDead() || op->code() != CPUI_CALLIND)
				continue;
			auto index = m_Impl->WdfIndex(op->getIn(0));
			if (index < 0)
				continue;
			auto const& framework = Wdf::Functions[index];
			// the globals: what is read from a global (its first parameter)
			if (globals && !*globals && op->numInput() > 1) {
				auto first = op->getIn(1);
				for (int i = 0; i < 8 && first->isWritten() && (first->getDef()->code() == CPUI_COPY || first->getDef()->code() == CPUI_CAST); i++)
					first = first->getDef()->getIn(0);
				if (first->getSpace() == arch->getDefaultDataSpace() && first->getSize() == p)
					*globals = first->getOffset();
				else if (first->isWritten() && first->getDef()->code() == CPUI_LOAD) {
					uint64_t address;
					bool there;
					if (valueOf(first->getDef()->getIn(1), 0, address, there) && !there)
						*globals = address;
				}
			}
			// its parameters after the globals (the call's inputs from 2)
			auto parameters = WdfParameters(framework.Parameters);
			for (size_t i = 0; i < parameters.size() && (int4)i + 2 < op->numInput(); i++) {
				auto const& [type, name] = parameters[i];
				uint64_t value;
				bool onStack;
				if (!valueOf(op->getIn((int4)i + 2), 0, value, onStack))
					continue;
				// a callback
				if (StartsWith(type, "PFN_")) {
					if (!onStack && value)
						callbacks.push_back({ name, type, framework.Name, value });
					continue;
				}
				// a structure with callbacks: those it is given (on the stack: the constants put there; a constant one: what it has)
				auto fields = m_Impl->WdfCallbackFields.end();
				for (auto skip : { 2, 1 })
					if (fields == m_Impl->WdfCallbackFields.end() && type.size() > 2 && type[0] == 'P' && (skip == 1 || type[1] == 'C'))
						fields = m_Impl->WdfCallbackFields.find(type.substr(skip));
				if (fields == m_Impl->WdfCallbackFields.end())
					continue;
				if (!onStack) {
					for (auto const& field : fields->second) {
						uint64_t callback = 0;
						if (m_Impl->Read && m_Impl->Read(value + field.Offset, (uint8_t*)&callback, p) && callback)
							callbacks.push_back({ field.Name, field.Type, framework.Name, callback });
					}
					continue;
				}
				// (the constants each place is given, by offset and size: a pointer may be put there in two halves of 4 bytes)
				auto base = (int64_t)value;
				std::map<std::pair<int64_t, int4>, std::set<uint64_t>> constants;
				for (auto it = fd->beginLoc(stack); it != fd->endLoc(stack); ++it) {
					auto vn = *it;
					uint64_t constant;
					bool there;
					if (vn->isWritten() && (vn->getSize() == p || vn->getSize() == 4) && valueOf(vn, base, constant, there) && !there && constant)
						constants[{ signedOffset(vn->getAddr().getOffset()) - base, vn->getSize() }].insert(constant);
				}
				for (auto const& field : fields->second) {
					std::set<uint64_t> found;
					if (auto whole = constants.find({ field.Offset, p }); whole != constants.end())
						found = whole->second;
					auto low = constants.find({ field.Offset, 4 }), high = constants.find({ field.Offset + 4, 4 });
					if (p == 8 && low != constants.end() && high != constants.end())
						for (auto l : low->second)
							for (auto h : high->second)
								found.insert((h << 32) | (l & 0xFFFFFFFF));
					for (auto callback : found)
						callbacks.push_back({ field.Name, field.Type, framework.Name, callback });
				}
			}
		}
		return true;
	}
	catch (LowlevelError const& e) {
		error = e.explain;
		return false;
	}
}

void GhidraDecompiler::AddFrameworkCallback(uint64_t address, std::string const& type) {
	if (!type.empty())
		m_Impl->WdfRoutines[address] = type;
}

std::string GhidraDecompiler::FrameworkFunction(uint32_t index) {
	return index < std::size(Wdf::Functions) ? Wdf::Functions[index].Name : std::string();
}

void GhidraDecompiler::Impl::DriverText(std::string& code) const {
	// "(Irp->IoStatus).Status": the parentheses of a chain of members (names, -> and .) that a member is taken of are not
	// needed; but for those of a call ("f(a->b).c", "(*p)(a->b).c") or an index. After a cast ("(int *)(a->b).c") they are
	// not: a member is taken before the cast.
	auto word = [](char c) { return isalnum((unsigned char)c) || c == '_'; };
	for (bool changed = true; changed; ) {
		changed = false;
		for (size_t open = code.find('('); open != std::string::npos; open = code.find('(', open + 1)) {
			// the chain
			size_t at = open + 1;
			bool arrow = false;
			int steps = 0;
			while (at < code.size()) {
				if (!word(code[at]) || isdigit((unsigned char)code[at]))
					break;
				while (at < code.size() && word(code[at]))
					at++;
				if (code.compare(at, 2, "->") == 0)
					arrow = true, at += 2, steps++;
				else if (at < code.size() && code[at] == '.')
					at++, steps++;
				else
					break;
			}
			if (!arrow || at >= code.size() || code[at] != ')' || (code.compare(at + 1, 2, "->") != 0 && code.compare(at + 1, 1, ".") != 0) ||
				!word(code[at - 1]))
				continue;
			// what is before it
			if (open > 0) {
				auto before = code[open - 1];
				if (word(before) || before == ']')
					continue;
				if (before == ')') {
					// (a cast: "(int *)", "(longlong)"; not a call through a pointer: "(*pcVar1)")
					auto start = code.rfind('(', open - 1);
					if (start == std::string::npos)
						continue;
					auto type = code.substr(start + 1, open - 2 - start);
					bool cast = !type.empty() && type[0] != '*' && word(type[0]) &&
						std::all_of(type.begin(), type.end(), [&](char c) { return word(c) || c == ' ' || c == '*'; });
					if (!cast)
						continue;
				}
			}
			code.erase(at, 1);
			code.erase(open, 1);
			changed = true;
		}
	}
	// a call of the framework, as the driver's source has it: "WdfDriverCreate(DriverObject, ...)", not
	// "(*WdfFunctions->WdfDriverCreate)(WdfDriverGlobals, DriverObject, ...)"
	if (WdfTable) {
		static std::unordered_set<std::string> const names = [] {
			std::unordered_set<std::string> names;
			for (auto const& f : Wdf::Functions)
				names.insert(f.Name);
			return names;
		}();
		static std::regex const call(R"(\(\*\w+(?:->|\.)(Wdf\w+)\)(\s*)\()");
		std::string result;
		auto last = code.cbegin();
		for (std::sregex_iterator it(code.cbegin(), code.cend(), call), done; it != done; ++it) {
			auto name = (*it)[1].str();
			if (names.find(name) == names.end())
				continue;
			// (the globals: a name, and after it the others, or none)
			auto at = (size_t)(it->position() + it->length());
			auto end = at;
			while (end < code.size() && (isalnum((unsigned char)code[end]) || code[end] == '_'))
				end++;
			if (end == at || end >= code.size() || (code[end] != ',' && code[end] != ')'))
				continue;
			if (code[end] == ',')
				for (end++; end < code.size() && code[end] == ' '; end++)
					;
			// (the line may break before the arguments: it still does)
			result.append(last, code.cbegin() + it->position());
			result += name + (*it)[2].str() + "(";
			last = code.cbegin() + end;
		}
		result.append(last, code.cend());
		code = std::move(result);
	}
	if (!Driver && ConstantNotes.empty())
		return;
	static char const* const majors[28] = {
		"IRP_MJ_CREATE", "IRP_MJ_CREATE_NAMED_PIPE", "IRP_MJ_CLOSE", "IRP_MJ_READ", "IRP_MJ_WRITE", "IRP_MJ_QUERY_INFORMATION",
		"IRP_MJ_SET_INFORMATION", "IRP_MJ_QUERY_EA", "IRP_MJ_SET_EA", "IRP_MJ_FLUSH_BUFFERS", "IRP_MJ_QUERY_VOLUME_INFORMATION",
		"IRP_MJ_SET_VOLUME_INFORMATION", "IRP_MJ_DIRECTORY_CONTROL", "IRP_MJ_FILE_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CONTROL",
		"IRP_MJ_INTERNAL_DEVICE_CONTROL", "IRP_MJ_SHUTDOWN", "IRP_MJ_LOCK_CONTROL", "IRP_MJ_CLEANUP", "IRP_MJ_CREATE_MAILSLOT",
		"IRP_MJ_QUERY_SECURITY", "IRP_MJ_SET_SECURITY", "IRP_MJ_POWER", "IRP_MJ_SYSTEM_CONTROL", "IRP_MJ_DEVICE_CHANGE",
		"IRP_MJ_QUERY_QUOTA", "IRP_MJ_SET_QUOTA", "IRP_MJ_PNP",
	};
	static std::regex const index(R"(MajorFunction\[(0x[0-9a-fA-F]+|[0-9]+)\])");
	static std::regex const constant(R"((?:case\s+|[=!]=\s*)(0x[0-9a-fA-F]+)\b)");
	std::string result;
	result.reserve(code.size());
	size_t start = 0;
	while (start < code.size()) {
		auto end = code.find('\n', start);
		auto line = code.substr(start, end == std::string::npos ? std::string::npos : end - start);
		if (Driver && line.find("MajorFunction[") != std::string::npos) {
			std::string named;
			auto last = line.cbegin();
			for (std::sregex_iterator it(line.begin(), line.end(), index), done; it != done; ++it) {
				auto value = std::stoull((*it)[1].str(), nullptr, 0);
				named.append(last, line.cbegin() + it->position());
				named += value < 28 ? std::string("MajorFunction[") + majors[value] + "]" : it->str();
				last = line.cbegin() + it->position() + it->length();
			}
			named.append(last, line.cend());
			line = named;
		}
		// (not in a comment of the line)
		if (!ConstantNotes.empty() && line.find("//") == std::string::npos) {
			std::vector<std::string> notes;
			for (std::sregex_iterator it(line.begin(), line.end(), constant), done; it != done; ++it)
				if (auto note = ConstantNotes.find(std::stoull((*it)[1].str(), nullptr, 16)); note != ConstantNotes.end() &&
					std::find(notes.begin(), notes.end(), note->second) == notes.end())
					notes.push_back(note->second);
			for (size_t i = 0; i < notes.size(); i++)
				line += (i ? ", " : "  // ") + notes[i];
		}
		result += line;
		if (end == std::string::npos)
			break;
		result += '\n';
		start = end + 1;
	}
	code = std::move(result);
}

void GhidraDecompiler::AddInterfaceGuid(uint64_t address, std::string const& interfaceType) {
	if (!interfaceType.empty())
		m_Impl->Interfaces[address] = interfaceType;
}

std::map<std::string, std::string> GhidraDecompiler::Impl::InterfaceVariables(Funcdata* fd) {
	std::map<std::string, std::string> found;
	auto stack = Arch->getStackSpace();
	if (!stack)
		return found;
	// what a value is, through copies and casts: the operation that makes it
	auto source = [](Varnode* vn) -> PcodeOp* {
		for (int depth = 0; vn && vn->isWritten() && depth < 4; depth++) {
			auto op = vn->getDef();
			if (op->code() != CPUI_COPY && op->code() != CPUI_CAST)
				return op;
			vn = op->getIn(0);
		}
		return nullptr;
	};
	// the address of a global (a constant, or PTRSUB(0, address)); 0 if it is not one
	auto global = [&](Varnode* vn) -> uint64_t {
		if (vn->isConstant())
			return vn->getOffset();
		if (auto op = source(vn); op && op->code() == CPUI_PTRSUB && op->getIn(0)->isConstant() && op->getIn(0)->getOffset() == 0 &&
			op->getIn(1)->isConstant())
			return op->getIn(1)->getOffset();
		if (vn->isWritten() && vn->getDef()->code() == CPUI_COPY && vn->getDef()->getIn(0)->isConstant())
			return vn->getDef()->getIn(0)->getOffset();
		return 0;
	};
	// the offset on the stack a value is the address of (PTRSUB or INT_ADD of the stack's base)
	auto onStack = [&](Varnode* vn, int64_t& offset) {
		auto op = source(vn);
		if (!op || (op->code() != CPUI_PTRSUB && op->code() != CPUI_INT_ADD) || !op->getIn(0)->isSpacebase() || !op->getIn(1)->isConstant())
			return false;
		auto bits = stack->getAddrSize() * 8;
		offset = (int64_t)op->getIn(1)->getOffset();
		if (bits < 64 && (offset & (1LL << (bits - 1))))
			offset -= 1LL << bits;
		return true;
	};
	// (the calls: those of the call specifications; the bank of operations has no list of them)
	for (int4 c = 0; c < fd->numCalls(); c++) {
		auto op = fd->getCallSpecs(c)->getOp();
		if (!op || op->isDead())
			continue;
		for (int4 i = 1; i + 1 < op->numInput(); i++) {
			auto iid = Interfaces.find(global(op->getIn(i)));
			int64_t offset;
			if (iid != Interfaces.end() && onStack(op->getIn(i + 1), offset))
				found.try_emplace("stack:" + std::to_string(offset), iid->second);
		}
	}
	return found;
}

void GhidraDecompiler::SetClassSource(ClassSource source) {
	m_Impl->ClassOf = std::move(source);
}

void GhidraDecompiler::SetFrameSource(FrameSource source) {
	m_Impl->Frames = std::move(source);
}

void GhidraDecompiler::SetBlockSource(BlockSource source) {
	m_Impl->Blocks = std::move(source);
}

// The function gets the name (an empty one: the name it had, from the caller, or one made up)
void GhidraDecompiler::RenameFunction(uint64_t address, std::string const& name) {
	auto arch = m_Impl->Arch.get();
	if (!arch)
		return;
	try {
		Address addr(arch->getDefaultCodeSpace(), address);
		auto fname = name;
		if (fname.empty() && m_Impl->Names)
			fname = m_Impl->Names(address);
		if (fname.empty())
			arch->nameFunction(addr, fname);
		// (a function keeps the name it was made with: one with another name is made in its place, and its prototype and
		// changes are set again when it is decompiled)
		auto global = arch->symboltab->getGlobalScope();
		if (auto fd = global->queryFunction(addr)) {
			if (fd->getName() == fname)
				return;
			global->removeSymbol(fd->getSymbol());
			m_Impl->Prototyped.erase(address);
			m_Impl->Localized.erase(address);
			m_Impl->Applied.erase(address);
		}
		AddFunction(address, fname);
	}
	catch (LowlevelError const& e) {
		m_Impl->Pending += name + ": " + e.explain + "\n";
	}
}

// A symbol of the global scope at the address is renamed (and retyped), or made; an empty name removes the symbol
void GhidraDecompiler::ChangeGlobal(uint64_t address, VariableChange const& change) {
	auto arch = m_Impl->Arch.get();
	if (!arch)
		return;
	try {
		Address addr(arch->getDefaultDataSpace(), address);
		auto global = arch->symboltab->getGlobalScope();
		auto entry = global->findAddr(addr, Address());
		auto sym = entry && entry->getAddr() == addr ? entry->getSymbol() : nullptr;
		if (sym && dynamic_cast<FunctionSymbol*>(sym))
			return;		// code, not a variable
		if (change.Name.empty()) {
			if (sym)
				global->removeSymbol(sym);
			return;
		}
		std::string error;
		auto type = m_Impl->ParseType(change.Type, error);
		if (!type) {
			m_Impl->Pending += change.Name + ": " + error + "\n";
			return;
		}
		uint4 locks = Varnode::namelock | (change.Retyped ? Varnode::typelock : 0);
		if (sym) {
			global->renameSymbol(sym, change.Name);
			if (change.Retyped)
				global->retypeSymbol(sym, type);
			global->setAttribute(sym, locks);
		}
		else
			global->setAttribute(global->addSymbol(change.Name, type, addr, Address())->getSymbol(), locks);
	}
	catch (LowlevelError const& e) {
		m_Impl->Pending += change.Name + ": " + e.explain + "\n";
	}
}

void GhidraDecompiler::AddGlobal(uint64_t address, std::string const& name, uint32_t type) {
	auto arch = m_Impl->Arch.get();
	if (!arch || name.empty())
		return;
	try {
		Address addr(arch->getDefaultDataSpace(), address);
		if (arch->symboltab->getGlobalScope()->queryFunction(addr))
			return;		// code, not a variable
		auto ct = type ? m_Impl->Convert(type) : m_Impl->Unknown((uint32_t)arch->getDefaultDataSpace()->getAddrSize());
		if (ct->getSize() <= 0)
			return;
		std::string basename;
		auto scope = ScopeOf(arch, name, basename);
		scope->addSymbol(basename, ct, addr, Address());
	}
	catch (LowlevelError const&) {
		// one that the decompiler does not take (overlapping another): it goes without
	}
}

namespace {
	// The code as the printer marks it up (packed: each token an element, the operation it shows by its time), as text and the
	// addresses of each line: those of the operations, labels and comments of the line; the prototype is at the entry.
	class MarkupReader {
	public:
		MarkupReader(Funcdata const* fd, std::string& text, GhidraDecompiler::LineAddresses& lines) : m_Text(text), m_Lines(lines) {
			for (auto it = fd->beginOpAll(); it != fd->endOpAll(); ++it)
				m_OpAddress.emplace(it->second->getTime(), it->second->getAddr().getOffset());
			m_Entry = fd->getAddress().getOffset();
			m_Lines.emplace_back();
		}

		// an element (a token, or a part of the code: a statement, a block...) and what is in it
		void Read(Decoder& decoder, bool proto = false) {
			auto id = decoder.openElement();
			if (id == ELEM_BREAK.getId()) {
				int indent = 0;
				for (uint4 attr; (attr = decoder.getNextAttributeId()) != 0; )
					if (attr == ATTRIB_INDENT.getId())
						indent = (int)decoder.readSignedInteger();
				m_Text += '\n';
				m_Lines.emplace_back();
				m_Text.append((size_t)std::max(0, indent), ' ');
				decoder.closeElement(id);
				return;
			}
			proto |= id == ELEM_FUNCPROTO.getId();
			bool located = id == ELEM_LABEL.getId() || id == ELEM_COMMENT.getId();
			for (uint4 attr; (attr = decoder.getNextAttributeId()) != 0; ) {
				if (attr == ATTRIB_OPREF.getId()) {
					if (auto it = m_OpAddress.find((uintm)decoder.readUnsignedInteger()); it != m_OpAddress.end())
						Add(it->second);
				}
				else if (attr == ATTRIB_OFF.getId() && located)
					Add(decoder.readUnsignedInteger());
				else if (attr == ATTRIB_CONTENT.getId()) {
					m_Text += decoder.readString();
					if (proto)
						Add(m_Entry);
				}
			}
			while (decoder.peekElement() != 0)
				Read(decoder, proto);
			decoder.closeElement(id);
		}

	private:
		void Add(uint64_t address) {
			auto& line = m_Lines.back();
			if (std::find(line.begin(), line.end(), address) == line.end())
				line.push_back(address);
		}

		std::string& m_Text;
		GhidraDecompiler::LineAddresses& m_Lines;
		std::unordered_map<uintm, uint64_t> m_OpAddress;
		uint64_t m_Entry;
	};
}

// The statements of a function, as lines of a block: a tab for its level, then those of their own. What it returns at its end
// is not one (a catch's handler returns where to continue, a __finally's nothing).
std::vector<std::string> GhidraDecompiler::BodyOf(uint64_t address) {
	std::string text, error;
	m_Impl->Nested = true;
	bool ok = false;
	try {
		ok = Decompile(address, {}, text, error);
	}
	catch (...) {
	}
	m_Impl->Nested = false;
	m_Impl->Frame = nullptr;
	if (!ok)
		return {};
	std::vector<std::string> lines;
	std::istringstream in(text);
	for (std::string line; std::getline(in, line); )
		lines.push_back(line);
	size_t open = lines.size(), close = 0;
	for (size_t i = 0; i < lines.size(); i++)
		if (lines[i] == "{") {
			open = i;
			break;
		}
	for (size_t i = lines.size(); i > 0; i--)
		if (lines[i - 1] == "}") {
			close = i - 1;
			break;
		}
	if (open >= close)
		return {};
	std::vector<std::string> body(lines.begin() + open + 1, lines.begin() + close);
	auto trimmed = [](std::string const& line) {
		auto first = line.find_first_not_of(' ');
		return first == std::string::npos ? std::string() : line.substr(first);
	};
	auto indentOf = [](std::string const& line) {
		auto first = line.find_first_not_of(' ');
		return first == std::string::npos ? std::string::npos : first;
	};
	// the halts (where it does not return), and the return at its end
	size_t base = std::string::npos;
	for (auto const& line : body)
		if (!trimmed(line).empty()) {
			base = indentOf(line);
			break;
		}
	if (base == std::string::npos)
		return {};
	std::vector<std::string> result;
	for (auto const& line : body) {
		auto statement = trimmed(line);
		if (statement.rfind("halt_", 0) == 0 || statement.rfind("halt(", 0) == 0)
			continue;
		result.push_back(line);
	}
	while (!result.empty() && trimmed(result.back()).empty())
		result.pop_back();
	// (the return may go on to the next lines: those up to the end are one statement, which only the last line ends)
	for (size_t i = result.size(); i > 0; i--) {
		auto text = trimmed(result[i - 1]);
		bool ends = !text.empty() && (text.back() == ';' || text.back() == '{' || text.back() == '}');
		if (i < result.size() && ends)
			break;
		if (indentOf(result[i - 1]) == base && text.rfind("return", 0) == 0) {
			result.erase(result.begin() + (i - 1), result.end());
			break;
		}
	}
	while (!result.empty() && trimmed(result.back()).empty())
		result.pop_back();
	// the declarations (before the first empty line; one may go on to the next lines) of the variables its statements do not
	// name are not shown
	if (auto blank = std::find_if(result.begin(), result.end(), [&](auto const& line) { return trimmed(line).empty(); }); blank != result.end()) {
		std::string statements;
		for (auto it = blank; it != result.end(); ++it)
			statements += *it + "\n";
		auto identifier = [](char c) { return isalnum((unsigned char)c) || c == '_' || c == '$'; };
		auto named = [&](std::string const& name) {
			for (auto at = statements.find(name); at != std::string::npos; at = statements.find(name, at + 1))
				if ((at == 0 || !identifier(statements[at - 1])) && (at + name.size() >= statements.size() || !identifier(statements[at + name.size()])))
					return true;
			return false;
		};
		std::vector<std::string> kept, declaration;
		for (auto it = result.begin(); it != blank; ++it) {
			declaration.push_back(*it);
			auto text = trimmed(*it);
			if (text.empty() || text.back() != ';')
				continue;
			// its name: the last identifier before the ";" (an array's before its "[")
			auto end = std::min(text.find('['), text.size() - 1);
			auto start = end;
			while (start > 0 && identifier(text[start - 1]))
				start--;
			auto name = text.substr(start, end - start);
			if (name.empty() || named(name))
				kept.insert(kept.end(), declaration.begin(), declaration.end());
			declaration.clear();
		}
		kept.insert(kept.end(), declaration.begin(), declaration.end());
		if (kept.empty())
			result.erase(result.begin(), blank + 1);
		else {
			auto rest = std::vector<std::string>(blank, result.end());
			result = std::move(kept);
			result.insert(result.end(), rest.begin(), rest.end());
		}
	}
	// (the empty line after the declarations, at the start, and none at all: nothing)
	bool any = std::any_of(result.begin(), result.end(), [&](auto const& line) { return !trimmed(line).empty(); });
	if (!any)
		return {};
	for (auto& line : result)
		line = line.size() > base ? "\t" + line.substr(base) : std::string("\t");
	return result;
}

bool GhidraDecompiler::Decompile(uint64_t address, std::string const& name, std::string& code, std::string& error, FunctionRefs* functions,
	LineAddresses* lines, Variables* variables) {
	if (!Open(error))
		return false;
	auto arch = m_Impl->Arch.get();
	try {
		Address addr(arch->getDefaultCodeSpace(), address);
		auto global = arch->symboltab->getGlobalScope();
		auto fd = global->queryFunction(addr);
		if (!fd) {
			std::string fname = name;
			if (fname.empty() && m_Impl->Names)
				fname = m_Impl->Names(address);
			if (fname.empty())
				arch->nameFunction(addr, fname);
			std::string basename;
			auto scope = ScopeOf(arch, fname, basename);
			fd = scope->addFunction(addr, basename)->getFunction();
		}
		// The user's changes to its variables: a function decompiled with others (or none) starts over, without the symbols
		// and the prototype they made
		std::vector<VariableChange> changes;
		if (m_Impl->Changes)
			m_Impl->Changes(address, changes);
		std::string applied;
		for (auto const& change : changes)
			applied += change.Key + "\t" + change.Name + "\t" + change.Type + (change.Retyped ? "\t+" : "") + "\n";
		bool changed = m_Impl->Applied[address] != applied;
		if (changed) {
			auto fname = fd->getName();
			global->removeSymbol(fd->getSymbol());
			m_Impl->Prototyped.erase(address);
			m_Impl->Localized.erase(address);
			m_Impl->RegisterLocals.erase(address);
			m_Impl->RegisterTyped.erase(address);
			m_Impl->ThisTyped.erase(address);
			m_Impl->InterfaceTyped.erase(address);
			m_Impl->RegisterChanges.erase(address);
			m_Impl->StackLocals.erase(address);
			m_Impl->SmallLocals.erase(address);
			fd = global->addFunction(addr, fname)->getFunction();
			m_Impl->Applied[address] = applied;
		}
		if (fd->isProcStarted())
			arch->clearAnalysis(fd);
		m_Impl->Messages.str({});		// what is said about this function
		m_Impl->Messages << m_Impl->Pending;
		m_Impl->Pending.clear();
		// the caller's blocks (its __try regions, its C++ try blocks), and the names of the functions they refer to (before the
		// code is read, from the start: a call of one has its name, as x86's of a __finally does)
		std::vector<Block> blocks;
		if (m_Impl->Blocks && !m_Impl->Nested)
			m_Impl->Blocks(address, blocks);
		for (auto const& block : blocks)
			for (auto const& [linkName, at] : block.Links)
				if (!global->queryFunction(Address(arch->getDefaultCodeSpace(), at)))
					AddFunction(at, linkName);

		m_Impl->ApplyPrototype(fd);
		if (m_Impl->Nested && m_Impl->Frame && !m_Impl->Frame->empty())
			m_Impl->ApplyFrame(fd, *m_Impl->Frame, m_Impl->FrameFunction, m_Impl->FrameRegister);
		else if (!m_Impl->Nested && m_Impl->Frames) {
			// a handler by itself: the variables of its function, as the symbols have them
			auto it = m_Impl->HandlerFrames.find(address);
			if (it == m_Impl->HandlerFrames.end()) {
				std::vector<Local> locals;
				std::string function, reg;
				if (!m_Impl->Frames(address, locals, function, reg))
					locals.clear();
				it = m_Impl->HandlerFrames.emplace(address, Impl::HandlerFrame{ m_Impl->FrameOf(locals), function, reg }).first;
			}
			if (!it->second.Variables.empty())
				m_Impl->ApplyFrame(fd, it->second.Variables, it->second.Function, it->second.Register);
		}
		m_Impl->ApplyLocals(fd);
		if (changed)
			m_Impl->ApplyChanges(fd, changes);

		auto action = arch->allacts.getCurrent();
		auto run = [&] {
			action->reset(*fd);
			return action->perform(*fd);
		};
		int4 result = run();

		// An indirect jump to a known function (through the slot of an import, as a thunk does) is a tail call: a call, then a
		// return. Ghidra first takes it for a switch whose table it cannot find, with warnings, so it is told what it is.
		bool more = false;
		for (int4 i = 0; i < fd->numCalls(); i++) {
			auto fc = fd->getCallSpecs(i);
			if (fc->isBadJumpTable() && !fc->getEntryAddress().isInvalid() && fc->getOp()) {
				fd->getOverride().insertFlowOverride(fc->getOp()->getAddr(), Override::CALL_RETURN);
				more = true;
				// a function that is only that jump (a thunk) passes its parameters on, which cannot be seen in it (this is
				// remembered: when it is decompiled again, the jump is already a call)
				auto entry = fc->getEntryAddress().getOffset();
				if (fc->getOp()->getAddr() == fd->getAddress())
					if (auto it = m_Impl->ImportModules.find(entry); it != m_Impl->ImportModules.end()) {
						auto callee = global->queryFunction(fc->getEntryAddress());
						m_Impl->Thunks[address] = "A thunk: it jumps to " + (callee ? callee->getName() : std::string("the import")) + " in "
							+ it->second + ". The parameters it passes on are not known here.";
					}
			}
		}
		if (auto it = m_Impl->Thunks.find(address); it != m_Impl->Thunks.end()) {
			// (with a prototype, what it passes on is known)
			auto note = it->second;
			if (fd->getFuncProto().isInputLocked())
				note = note.substr(0, note.find(" The parameters"));
			m_Impl->Messages << note << "\n";
		}

		// the names and prototypes of the functions it calls: if there are any, it is decompiled again with them
		for (int4 i = 0; i < fd->numCalls(); i++) {
			auto fc = fd->getCallSpecs(i);
			auto const& entry = fc->getEntryAddress();
			if (entry.isInvalid())
				continue;
			auto callee = fc->getFuncdata();
			if (!callee)
				callee = global->queryFunction(entry);
			if (!callee && m_Impl->Names) {
				auto calleeName = m_Impl->Names(entry.getOffset());
				if (!calleeName.empty()) {
					AddFunction(entry.getOffset(), calleeName);
					callee = global->queryFunction(entry);
					more |= callee != nullptr;
				}
			}
			if (callee && m_Impl->ApplyPrototype(callee))
				more = true;
			if (callee && m_Impl->ApplyFixup(callee))
				more = true;
		}
		if (more) {
			arch->clearAnalysis(fd);
			result = run();
		}

		// A virtual function of a class (without a prototype): its first parameter, "this", a pointer to it; the others as the
		// decompiler found them (once: they are kept)
		// A driver's routine: DriverEntry, DriverUnload, a dispatch routine, DriverStartIo; once
		if (auto routine = m_Impl->DriverRoutines.find(address); !m_Impl->Nested && routine != m_Impl->DriverRoutines.end() &&
			m_Impl->DriverObject && m_Impl->DeviceObject && m_Impl->Irp && m_Impl->DriverTyped.insert(address).second) {
			auto& proto = fd->getFuncProto();
			if (!proto.isInputLocked())
				try {
					using Kind = Impl::DriverRoutine;
					auto space = arch->getDefaultDataSpace();
					auto pointerTo = [&](Datatype* t) { return arch->types->getTypePointer(space->getAddrSize(), t, space->getWordSize()); };
					PrototypePieces pieces;
					pieces.model = proto.hasModel() ? arch->getModel(proto.getModelName()) : arch->defaultfp;
					pieces.name = fd->getName();
					std::string error;
					auto status = m_Impl->ParseType("NTSTATUS", error);
					if (!status)
						status = arch->types->getBase(4, TYPE_INT);
					auto kind = routine->second;
					auto types = arch->types;
					auto u32 = types->getBase(4, TYPE_UINT);
					auto voidPointer = pointerTo(types->getTypeVoid());
					pieces.firstVarArgSlot = -1;
					switch (kind) {
						case Kind::Entry: case Kind::Unload:
							pieces.outtype = kind == Kind::Entry ? status : types->getTypeVoid();
							pieces.intypes = { pointerTo(m_Impl->DriverObject) };
							pieces.innames = { "DriverObject" };
							if (auto path = m_Impl->ParseType("UNICODE_STRING", error); path && kind == Kind::Entry) {
								pieces.intypes.push_back(pointerTo(path));
								pieces.innames.push_back("RegistryPath");
							}
							break;
						case Kind::Dispatch: case Kind::StartIo:
							pieces.outtype = kind == Kind::Dispatch ? status : types->getTypeVoid();
							pieces.intypes = { pointerTo(m_Impl->DeviceObject), pointerTo(m_Impl->Irp) };
							pieces.innames = { "DeviceObject", "Irp" };
							break;
						case Kind::AddDevice:
							pieces.outtype = status;
							pieces.intypes = { pointerTo(m_Impl->DriverObject), pointerTo(m_Impl->DeviceObject) };
							pieces.innames = { "DriverObject", "PhysicalDeviceObject" };
							break;
						case Kind::PreOperation: case Kind::PostOperation:
							pieces.outtype = kind == Kind::PreOperation ? m_Impl->PreStatus : m_Impl->PostStatus;
							pieces.intypes = { pointerTo(m_Impl->CallbackData), pointerTo(m_Impl->RelatedObjects),
								kind == Kind::PreOperation ? pointerTo(voidPointer) : voidPointer };
							pieces.innames = { "Data", "FltObjects", "CompletionContext" };
							if (kind == Kind::PostOperation) {
								pieces.intypes.push_back(u32);
								pieces.innames.push_back("Flags");
							}
							break;
						case Kind::FilterUnload:
							pieces.outtype = status;
							pieces.intypes = { u32 };
							pieces.innames = { "Flags" };
							break;
						case Kind::InstanceSetup:
							pieces.outtype = status;
							pieces.intypes = { pointerTo(m_Impl->RelatedObjects), u32, u32, u32 };
							pieces.innames = { "FltObjects", "Flags", "VolumeDeviceType", "VolumeFilesystemType" };
							break;
						case Kind::InstanceQueryTeardown: case Kind::InstanceTeardown:
							pieces.outtype = kind == Kind::InstanceQueryTeardown ? status : types->getTypeVoid();
							pieces.intypes = { pointerTo(m_Impl->RelatedObjects), u32 };
							pieces.innames = { "FltObjects", kind == Kind::InstanceQueryTeardown ? "Flags" : "Reason" };
							break;
					}
					if (!pieces.outtype)
						pieces.model = nullptr;
					if (pieces.model) {
						proto.setPieces(pieces);
						proto.setInputLock(true);
						proto.setOutputLock(true);
						arch->clearAnalysis(fd);
						result = run();
					}
				}
				catch (LowlevelError const&) {
				}
		}

		// a callback of a driver of the framework: of its prototype
		if (auto routine = m_Impl->WdfRoutines.find(address); !m_Impl->Nested && routine != m_Impl->WdfRoutines.end() &&
			m_Impl->DriverTyped.insert(address).second) {
			auto prototype = m_Impl->WdfPrototypes.find(routine->second);
			auto& proto = fd->getFuncProto();
			if (prototype != m_Impl->WdfPrototypes.end() && !proto.isInputLocked())
				try {
					auto pieces = prototype->second;
					pieces.name = fd->getName();
					proto.setPieces(pieces);
					proto.setInputLock(true);
					proto.setOutputLock(true);
					arch->clearAnalysis(fd);
					result = run();
				}
				catch (LowlevelError const&) {
				}
		}

		// (so is a function whose first parameter is known otherwise: a driver's DriverEntry, of its DRIVER_OBJECT)
		if (!m_Impl->Nested && (m_Impl->ClassOf || !m_Impl->FirstParameters.empty()) && m_Impl->ThisTyped.insert(address).second) {
			std::string className;
			auto& proto = fd->getFuncProto();
			Datatype* firstType = nullptr;
			std::string firstName = "this";
			ProtoModel* model = proto.hasModel() ? arch->getModel(proto.getModelName()) : arch->defaultfp;
			if (auto known = m_Impl->ClassOf && m_Impl->ClassOf(address, className) ? m_Impl->Classes.find(className) : m_Impl->Classes.end();
				known != m_Impl->Classes.end()) {
				firstType = known->second;
				if (auto thiscall = arch->getModel("__thiscall"))
					model = thiscall;
			}
			else if (auto first = m_Impl->FirstParameters.find(address); first != m_Impl->FirstParameters.end())
				std::tie(firstType, firstName) = first->second;
			if (firstType && model && !proto.isInputLocked() && proto.numParams() > 0)
				try {
					auto space = arch->getDefaultDataSpace();
					PrototypePieces pieces;
					pieces.model = model;
					pieces.name = fd->getName();
					pieces.outtype = proto.getOutputType();
					pieces.firstVarArgSlot = -1;
					for (int4 i = 0; i < proto.numParams(); i++) {
						pieces.intypes.push_back(i == 0 ? arch->types->getTypePointer(space->getAddrSize(), firstType, space->getWordSize()) :
							proto.getParam(i)->getType());
						// (the names the user gave them stay)
						auto name = proto.getParam(i)->getName();
						if (name.empty() || StartsWith(name, "param_"))
							name = i == 0 ? firstName : "param_" + std::to_string(i + 1);
						pieces.innames.push_back(name);
					}
					proto.setPieces(pieces);
					proto.setInputLock(true);
					proto.setOutputLock(false);
					arch->clearAnalysis(fd);
					result = run();
				}
				catch (LowlevelError const&) {
				}
		}

		// The variables on the stack that interfaces are put in (by the IIDs passed with their addresses), as pointers to the
		// interfaces: once, then again (those the user changed are the user's)
		if (!m_Impl->Nested && !m_Impl->Interfaces.empty() && m_Impl->InterfaceTyped.insert(address).second) {
			std::vector<VariableChange> typed;
			std::set<std::string> names;
			for (auto const& [key, type] : m_Impl->InterfaceVariables(fd)) {
				if (std::any_of(changes.begin(), changes.end(), [&](auto const& c) { return c.Key == key; }))
					continue;
				// "pFileOpenDialog" of IFileOpenDialog ("p", "p2"... for the same one)
				auto name = "p" + (type.size() > 1 && type[0] == 'I' && isupper((unsigned char)type[1]) ? type.substr(1) : type);
				for (int n = 2; !names.insert(name).second; n++)
					name = "p" + type.substr(type[0] == 'I' ? 1 : 0) + std::to_string(n);
				typed.push_back({ key, name, type + " *", true });
			}
			if (!typed.empty()) {
				auto messages = m_Impl->Messages.str();
				m_Impl->ApplyChanges(fd, typed);
				m_Impl->Messages.str(messages);		// (those that do not fit are not the user's to know of)
				m_Impl->Messages.seekp(0, std::ios::end);
				arch->clearAnalysis(fd);
				result = run();
			}
		}

		// The variables of the symbols in registers, of their types: once, a symbol (of the value, as the decompiler finds it
		// again) for a value of one whose type tells more than the decompiler's (a pointer to a structure...), then again
		auto& registerChanges = m_Impl->RegisterChanges[address];
		auto changeOf = [&](Impl::RegisterLocal const* local) -> VariableChange const* {
			auto it = registerChanges.find(local->Name);
			return it == registerChanges.end() ? nullptr : &it->second;
		};
		if (m_Impl->RegisterLocals.count(address) && m_Impl->RegisterTyped.insert(address).second) {
			auto scope = fd->getScopeLocal();
			bool typed = false;
			std::unordered_set<Impl::RegisterLocal const*> done;
			for (auto [vn, local] : m_Impl->RegisterValues(fd))
				try {
					auto type = local->Type;
					auto change = changeOf(local);
					std::string error;
					if (change && change->Retyped)
						type = m_Impl->ParseType(change->Type, error);
					if (!type)
						continue;
					auto meta = type->getMetatype();
					bool telling = (change && change->Retyped) || type->isEnumType() || meta == TYPE_STRUCT || meta == TYPE_UNION ||
						meta == TYPE_FLOAT || (meta == TYPE_PTR && ((TypePointer*)type)->getPtrTo()->getMetatype() != TYPE_VOID &&
							((TypePointer*)type)->getPtrTo()->getMetatype() != TYPE_UNKNOWN);
					auto high = vn->getHigh();
					if (!telling || high->getType() == type || (high->getSymbol() && high->getSymbol()->isTypeLocked()) ||
						!done.insert(local).second)
						continue;
					DynamicHash hash;
					hash.uniqueHash(vn, fd);
					if (hash.getHash() == 0)
						continue;
					scope->setAttribute(scope->addDynamicSymbol(change ? change->Name : local->Name, type, hash.getAddress(), hash.getHash()),
						Varnode::namelock | Varnode::typelock);
					typed = true;
				}
				catch (LowlevelError const&) {
				}
			if (typed) {
				arch->clearAnalysis(fd);
				result = run();
			}
		}

		// The variables the decompiler named are named without their types: those on the stack local_ and their offset,
		// those in registers Var and a number, the global ones Ram and their address
		{
			auto scope = fd->getScopeLocal();
			// the variables of the symbols in registers (one that has a symbol of its own is named)
			std::unordered_map<Symbol*, std::string> registerNames;
			m_Impl->RegisterKeys.clear();
			for (auto [vn, local] : m_Impl->RegisterValues(fd))
				try {
					auto sym = vn->getHigh()->getSymbol();
					if (!sym || m_Impl->RegisterKeys.count(sym))
						continue;
					m_Impl->RegisterKeys[sym] = "pdb:" + local->Name;
					if (!sym->isNameLocked())
						registerNames[sym] = changeOf(local) ? changeOf(local)->Name : local->Name;
				}
				catch (LowlevelError const&) {
				}
			// The variables of the symbols on the stack that the code of the function does not use (optimized code keeps them in
			// registers, or a handler of an exception uses them): not shown, nor the decompiler's warning about each (and the name
			// of one is free for its value in a register)
			std::unordered_set<std::string> freed;		// their names
			if (auto known = m_Impl->StackLocals.find(address); known != m_Impl->StackLocals.end() && !known->second.empty()) {
				std::unordered_set<Symbol*> used;
				for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
					auto vn = *it;
					if (auto entry = vn->getSymbolEntry())
						used.insert(entry->getSymbol());
					if (!vn->isAnnotation() && (!vn->isFree() || vn->isConstant()))
						try {
							if (auto sym = vn->getHigh()->getSymbol())
								used.insert(sym);
						}
						catch (LowlevelError const&) {
						}
				}
				std::unordered_set<std::string> unused;
				for (auto it = known->second.begin(); it != known->second.end(); )
					if (!used.count(*it)) {
						unused.insert("WARNING: Variable defined which should be unmapped: " + (*it)->getName());
						freed.insert((*it)->getName());
						scope->removeSymbol(*it);
						it = known->second.erase(it);
					}
					else
						++it;
				std::vector<Comment*> warnings;
				for (auto it = arch->commentdb->beginComment(fd->getAddress()); it != arch->commentdb->endComment(fd->getAddress()); ++it)
					if ((*it)->getType() == Comment::warningheader && unused.count((*it)->getText()))
						warnings.push_back(*it);
				for (auto comment : warnings)
					arch->commentdb->deleteComment(comment);
			}
			// A name the decompiler made unique ("a_00", "a_x00001") while such a variable had it (the value that was stored
			// in it, named after the parameter of a call it is passed to): that name
			if (!freed.empty()) {
				std::vector<std::pair<Symbol*, std::string>> back;
				auto check = [&](Symbol* sym) {
					if (!sym)
						return;
					auto const& name = sym->getName();
					auto under = name.rfind('_');
					if (under == std::string::npos || !freed.count(name.substr(0, under)))
						return;
					auto digits = std::string_view(name).substr(under + 1);
					bool x = !digits.empty() && digits[0] == 'x';
					if (x)
						digits.remove_prefix(1);
					if (digits.size() != (x ? 5u : 2u) || !std::all_of(digits.begin(), digits.end(), [](char c) { return c >= '0' && c <= '9'; }))
						return;
					std::vector<Symbol*> named;
					scope->findByName(name.substr(0, under), named);
					if (named.empty()) {
						back.emplace_back(sym, name.substr(0, under));
						freed.erase(name.substr(0, under));
					}
				};
				for (auto it = scope->begin(); it != scope->end(); ++it)
					check((*it)->getSymbol());
				for (auto it = scope->beginDynamic(); it != scope->endDynamic(); ++it)
					check(it->getSymbol());
				for (auto& [sym, name] : back)
					scope->renameSymbol(sym, name);
			}
			std::vector<std::pair<Symbol*, std::string>> renames;
			std::unordered_set<std::string> names;
			std::unordered_set<Symbol*> seen;
			auto consider = [&](Symbol* sym) {
				if (!sym || sym->isNameLocked() || !seen.insert(sym).second)
					return;
				auto registerName = registerNames.find(sym);
				auto name = registerName != registerNames.end() ? registerName->second :
					sym->getScope()->isGlobal() ? std::string() : StackName(sym->getName());
				if (name.empty())
					name = Untyped(sym->getName());
				// (a global one, of its section: "data_140005000")
				if (auto section = m_Impl->SectionName(name); !section.empty())
					name = section;
				if (name.empty())
					return;
				// (unique: a variable of the symbols may have the name already)
				auto unique = name;
				for (int n = 2; names.count(unique); n++)
					unique = name + "_" + std::to_string(n);
				names.insert(unique);
				renames.emplace_back(sym, unique);
			};
			for (auto it = scope->begin(); it != scope->end(); ++it)
				if (auto sym = (*it)->getSymbol())
					names.insert(sym->getName());
			for (auto it = scope->beginDynamic(); it != scope->endDynamic(); ++it)
				if (auto sym = it->getSymbol())
					names.insert(sym->getName());
			for (auto it = scope->begin(); it != scope->end(); ++it)
				consider((*it)->getSymbol());
			for (auto it = scope->beginDynamic(); it != scope->endDynamic(); ++it)
				consider(it->getSymbol());
			// the global variables the function uses (read and written, or referred to by their addresses)
			for (auto it = fd->beginLoc(); it != fd->endLoc(); ++it) {
				auto vn = *it;
				Symbol* sym = nullptr;
				if (auto entry = vn->getSymbolEntry())
					sym = entry->getSymbol();
				if (!sym && !vn->isAnnotation() && (!vn->isFree() || vn->isConstant()))
					try {
						sym = vn->getHigh()->getSymbol();
					}
					catch (LowlevelError const&) {
					}
				if (sym && sym->getScope()->isGlobal() && !dynamic_cast<FunctionSymbol*>(sym))
					consider(sym);
			}
			for (auto& [sym, name] : renames)
				sym->getScope()->renameSymbol(sym, name);
		}

		// the user's comments in the function's code (in its blocks: an instruction may not be an operation of its own)
		if (m_Impl->Comments) {
			std::vector<std::pair<uint64_t, std::string>> comments;
			m_Impl->Comments(comments);
			arch->commentdb->clearType(fd->getAddress(), Comment::user2);
			auto const& blocks = fd->getBasicBlocks();
			for (auto const& [at, text] : comments) {
				Address where(arch->getDefaultCodeSpace(), at);
				for (int4 i = 0; i < blocks.getSize(); i++) {
					auto block = static_cast<BlockBasic*>(blocks.getBlock(i));
					if (block->getStart() <= where && where <= block->getStop()) {
						arch->commentdb->addComment(Comment::user2, fd->getAddress(), where, text);
						break;
					}
				}
			}
		}

		// (a call through Control Flow Guard's dispatch is the call it makes: that it was made so is not worth a warning)
		{
			std::vector<Comment*> warnings;
			for (auto it = arch->commentdb->beginComment(fd->getAddress()); it != arch->commentdb->endComment(fd->getAddress()); ++it)
				if ((*it)->getType() == Comment::warningheader && (*it)->getText().find("replaced with injection: guard_dispatch_icall") != std::string::npos)
					warnings.push_back(*it);
			for (auto comment : warnings)
				arch->commentdb->deleteComment(comment);
		}

		// (the blocks are placed by the addresses of the lines)
		GhidraDecompiler::LineAddresses ownLines;
		auto lineMap = lines ? lines : blocks.empty() ? nullptr : &ownLines;

		std::ostringstream out;
		if (result < 0)
			out << "/* The decompiler stopped before it was done */\n";
		// the decompiler's messages (types it could not take, warnings), as a comment
		if (auto messages = m_Impl->Messages.str(); !messages.empty()) {
			out << "/*\n";
			std::istringstream lines(messages);
			for (std::string line; std::getline(lines, line); )
				if (!line.empty())
					out << " * " << line << "\n";
			out << " */\n";
		}
		if (lineMap) {
			// marked up: the text is read back from it, with the addresses of its lines (the lines of the comment above have none)
			lineMap->clear();
			auto header = out.str();
			for (auto ch : header)
				if (ch == '\n')
					lineMap->emplace_back();
			std::ostringstream markup;
			arch->print->setMarkup(true);
			arch->print->setOutputStream(&markup);
			try {
				arch->print->docFunction(fd);
			}
			catch (...) {
				arch->print->setMarkup(false);
				throw;
			}
			arch->print->setMarkup(false);
			std::istringstream in(markup.str());
			PackedDecode decoder(arch);
			decoder.ingestStream(in);
			std::string text;
			GhidraDecompiler::LineAddresses body;
			MarkupReader reader(fd, text, body);
			while (decoder.peekElement() != 0)
				reader.Read(decoder);
			code = header + text;
			if (!code.empty() && code.back() != '\n')
				code += '\n';
			lineMap->insert(lineMap->end(), body.begin(), body.end());
		}
		else {
			arch->print->setOutputStream(&out);
			arch->print->docFunction(fd);
			code = out.str();
		}

		IndentComments(code);
		// a store of the low byte of a small variable is a store of it
		if (auto small = m_Impl->SmallLocals.find(address); small != m_Impl->SmallLocals.end())
			for (auto const& variable : small->second) {
				auto pattern = variable + " = CONCAT31(" + variable + "._1_3_,";
				for (size_t at = code.find(pattern); at != std::string::npos; at = code.find(pattern, at)) {
					auto value = at + pattern.size();
					auto close = code.find(");", value);
					if (close == std::string::npos || code.find('\n', value) < close)
						break;
					code.replace(at, close + 2 - at, variable + " = " + code.substr(value, close - value) + ";");
					at += variable.size();
				}
			}
		// the code of the blocks' handlers, in them (after the code of this function is made: the decompiler is used again).
		// The variables of this function on the stack that they reach: those of the symbols, then those the decompiler found.
		std::vector<Impl::FrameVariable> stack;
		if (std::any_of(blocks.begin(), blocks.end(), [](auto const& b) { return !b.Bodies.empty(); }))
			if (auto space = arch->getStackSpace()) {
				auto scope = fd->getScopeLocal();
				for (auto it = scope->begin(); it != scope->end(); ++it) {
					auto entry = *it;
					auto sym = entry->getSymbol();
					if (entry->getAddr().getSpace() != space || !sym || sym->getName().empty() || entry->getOffset() != 0)
						continue;
					auto bits = space->getAddrSize() * 8;
					auto offset = (int64_t)entry->getAddr().getOffset();
					if (bits < 64 && (offset & (1LL << (bits - 1))))
						offset -= 1LL << bits;
					stack.push_back({ sym->getName(), offset, sym->getType() });
				}
			}
		for (auto& block : blocks) {
			std::sort(block.Bodies.begin(), block.Bodies.end(), [](auto const& a, auto const& b) { return a.Line > b.Line; });
			for (auto const& body : block.Bodies)
				if (body.Line < block.Close.size()) {
					auto frame = m_Impl->FrameOf(body.Frame);
					if (body.FrameSize)
						for (auto const& v : stack)
							frame.push_back({ v.Name, v.Offset + body.FrameSize, v.Type });
					m_Impl->Frame = &frame;
					m_Impl->FrameFunction = fd->getName();
					m_Impl->FrameRegister = body.FrameRegister;
					auto statements = BodyOf(body.Address);
					m_Impl->Frame = nullptr;
					block.Close.insert(block.Close.begin() + body.Line + 1, statements.begin(), statements.end());
				}
		}
		if (lineMap && !blocks.empty())
			ShowBlocks(code, *lineMap, blocks);
		m_Impl->DriverText(code);
		if (variables)
			m_Impl->CollectVariables(fd, *variables);
		if (functions) {
			functions->clear();
			functions->emplace_back(fd->getName(), address);
			for (int4 i = 0; i < fd->numCalls(); i++) {
				auto fc = fd->getCallSpecs(i);
				auto const& entry = fc->getEntryAddress();
				if (entry.isInvalid())
					continue;
				if (!fc->getName().empty())
					functions->emplace_back(fc->getName(), entry.getOffset());
				if (auto callee = fc->getFuncdata(); callee && callee->getName() != fc->getName())
					functions->emplace_back(callee->getName(), entry.getOffset());
			}
			for (auto const& block : blocks)
				for (auto const& link : block.Links)
					functions->push_back(link);
		}
		return true;
	}
	catch (LowlevelError const& e) {
		error = e.explain;
	}
	catch (DecoderError const& e) {
		error = e.explain;
	}
	return false;
}
