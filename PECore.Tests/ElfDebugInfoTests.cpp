#include "TestCommon.h"
#include "ByteWriter.h"
#include <ElfFile.h>
#include <ElfDebugInfo.h>
#include <zlib.h>
#include <algorithm>
#include <map>

namespace {
	using Bytes = std::vector<uint8_t>;

	struct TestSection {
		std::string Name;
		Bytes Data;
		uint64_t Flags{};
		uint32_t Type{ 1 };		// SHT_PROGBITS
	};

	// A little-endian ELF64 executable that has only the sections given (and the section names)
	Bytes BuildElf(std::vector<TestSection> sections) {
		ByteWriter names;
		names.U8(0);
		std::vector<uint32_t> nameOffsets;
		sections.push_back({ ".shstrtab", {}, 0, 3 });
		for (auto const& s : sections) {
			nameOffsets.push_back((uint32_t)names.Bytes.size());
			for (char c : s.Name)
				names.U8((uint8_t)c);
			names.U8(0);
		}
		sections.back().Data = names.Bytes;

		ByteWriter w;
		w.Bytes.resize(64);
		std::vector<uint64_t> offsets;
		for (auto const& s : sections) {
			w.Align(8);
			offsets.push_back(w.Bytes.size());
			w.Bytes.insert(w.Bytes.end(), s.Data.begin(), s.Data.end());
		}
		w.Align(8);
		uint64_t shoff = w.Bytes.size();
		// the null section, then the others
		w.Bytes.resize(w.Bytes.size() + 64);
		for (size_t i = 0; i < sections.size(); i++) {
			auto const& s = sections[i];
			w.U32(nameOffsets[i]).U32(s.Type);
			w.U32((uint32_t)s.Flags).U32((uint32_t)(s.Flags >> 32));
			w.U32(0).U32(0);											// address
			w.U32((uint32_t)offsets[i]).U32(0);
			w.U32((uint32_t)s.Data.size()).U32(0);
			w.U32(0).U32(0);											// link, info
			w.U32(1).U32(0);											// alignment
			w.U32(0).U32(0);											// entry size
		}
		auto& b = w.Bytes;
		uint8_t ident[16] = { 0x7F, 'E', 'L', 'F', 2, 1, 1 };
		memcpy(b.data(), ident, 16);
		auto put16 = [&](size_t at, uint16_t v) { memcpy(b.data() + at, &v, 2); };
		auto put32 = [&](size_t at, uint32_t v) { memcpy(b.data() + at, &v, 4); };
		auto put64 = [&](size_t at, uint64_t v) { memcpy(b.data() + at, &v, 8); };
		put16(16, 2);			// ET_EXEC
		put16(18, 62);			// x86-64
		put32(20, 1);
		put64(40, shoff);
		put16(52, 64);
		put16(54, 56);
		put16(58, 64);
		put16(60, (uint16_t)(sections.size() + 1));
		put16(62, (uint16_t)sections.size());	// .shstrtab, the last one
		return b;
	}

	void Uleb(ByteWriter& w, uint64_t v) {
		do {
			uint8_t b = v & 0x7F;
			v >>= 7;
			w.U8(b | (v ? 0x80 : 0));
		} while (v);
	}

	void CString(ByteWriter& w, std::string_view s) {
		for (char c : s)
			w.U8((uint8_t)c);
		w.U8(0);
	}

	void U64(ByteWriter& w, uint64_t v) {
		w.U32((uint32_t)v).U32((uint32_t)(v >> 32));
	}

	// DWARF 4: a compile unit with a function, and a definition that has its name in its declaration (a member function)
	struct Dwarf4 {
		Bytes Abbrev, Info, Str;
	};

	Dwarf4 BuildDwarf4() {
		ByteWriter str;
		str.U8(0);
		auto file = (uint32_t)str.Bytes.size();
		CString(str, "widget.cpp");
		auto linkage = (uint32_t)str.Bytes.size();
		CString(str, "_Z3addii");

		ByteWriter a;
		// 1: the unit (children): name strp, producer string, language data1, low_pc addr, high_pc data4, comp_dir string
		Uleb(a, 1); Uleb(a, 0x11); a.U8(1);
		Uleb(a, 0x03); Uleb(a, 0x0E); Uleb(a, 0x25); Uleb(a, 0x08); Uleb(a, 0x13); Uleb(a, 0x0B);
		Uleb(a, 0x11); Uleb(a, 0x01); Uleb(a, 0x12); Uleb(a, 0x06); Uleb(a, 0x1B); Uleb(a, 0x08); a.U8(0); a.U8(0);
		// 2: a function: name string, linkage name strp, low_pc addr, high_pc data4, external flag_present, decl_line data1
		Uleb(a, 2); Uleb(a, 0x2E); a.U8(0);
		Uleb(a, 0x03); Uleb(a, 0x08); Uleb(a, 0x6E); Uleb(a, 0x0E); Uleb(a, 0x11); Uleb(a, 0x01); Uleb(a, 0x12); Uleb(a, 0x06);
		Uleb(a, 0x3F); Uleb(a, 0x19); Uleb(a, 0x3B); Uleb(a, 0x0B); a.U8(0); a.U8(0);
		// 3: a definition: specification ref4, low_pc addr, high_pc data4
		Uleb(a, 3); Uleb(a, 0x2E); a.U8(0);
		Uleb(a, 0x47); Uleb(a, 0x13); Uleb(a, 0x11); Uleb(a, 0x01); Uleb(a, 0x12); Uleb(a, 0x06); a.U8(0); a.U8(0);
		// 4: a declaration: name string, linkage name string, declaration flag_present
		Uleb(a, 4); Uleb(a, 0x2E); a.U8(0);
		Uleb(a, 0x03); Uleb(a, 0x08); Uleb(a, 0x6E); Uleb(a, 0x08); Uleb(a, 0x3C); Uleb(a, 0x19); a.U8(0); a.U8(0);
		a.U8(0);

		ByteWriter body;
		body.U16(4).U32(0).U8(8);	// version, abbreviations at 0, addresses of 8 bytes
		Uleb(body, 1);
		body.U32(file);
		CString(body, "GNU C++14 15.2.0 -g");
		body.U8(0x21);
		U64(body, 0x401000);
		body.U32(0x100);
		CString(body, "/home/dev/src");
		Uleb(body, 2);
		CString(body, "add");
		body.U32(linkage);
		U64(body, 0x401000);
		body.U32(0x20);
		body.U8(7);
		// the definition refers to the declaration after it: its offset in the unit
		Uleb(body, 3);
		auto refAt = body.Bytes.size();
		body.U32(0);
		U64(body, 0x401020);
		body.U32(0x30);
		auto declaration = (uint32_t)(4 + body.Bytes.size());	// from the start of the unit (the length comes first)
		memcpy(body.Bytes.data() + refAt, &declaration, 4);
		Uleb(body, 4);
		CString(body, "run");
		CString(body, "_ZN6Widget3runEv");
		body.U8(0);		// the end of the children of the unit

		ByteWriter info;
		info.U32((uint32_t)body.Bytes.size());
		info.Bytes.insert(info.Bytes.end(), body.Bytes.begin(), body.Bytes.end());
		return { a.Bytes, info.Bytes, str.Bytes };
	}

	std::span<const std::byte> AsBytes(Bytes const& b) {
		return std::as_bytes(std::span(b));
	}

	// a type of the DWARF as C ("struct Point *", "int[2][3]", "int (int, ...)")
	std::string TypeText(DwarfInfo const& info, uint32_t id, int depth = 0) {
		auto t = info.TypeOf(id);
		if (!t)
			return "void";
		if (depth > 8)
			return "...";
		switch (t->Kind) {
			case DwarfTypeKind::Pointer: return TypeText(info, t->Target, depth + 1) + " *";
			case DwarfTypeKind::Array: return TypeText(info, t->Target, depth + 1) + "[" + std::to_string(t->Count) + "]";
			case DwarfTypeKind::Struct: return "struct " + (t->Name.empty() ? std::string("?") : t->Name);
			case DwarfTypeKind::Union: return "union " + (t->Name.empty() ? std::string("?") : t->Name);
			case DwarfTypeKind::Enum: return "enum " + (t->Name.empty() ? std::string("?") : t->Name);
			case DwarfTypeKind::Function:
			{
				std::string s = TypeText(info, t->Target, depth + 1) + " (";
				for (size_t i = 0; i < t->Parameters.size(); i++)
					s += (i ? ", " : "") + TypeText(info, t->Parameters[i], depth + 1);
				if (t->Variadic)
					s += t->Parameters.empty() ? "..." : ", ...";
				return s + ")";
			}
			case DwarfTypeKind::Void: return t->Name.empty() ? "void" : t->Name;
			default: return t->Name.empty() ? std::format("?{}", t->Size) : t->Name;
		}
	}
}

TEST_CASE("The DWARF 4 of an ELF file", "[elf][dwarf]") {
	auto dwarf = BuildDwarf4();
	auto data = BuildElf({ { ".debug_abbrev", dwarf.Abbrev }, { ".debug_info", dwarf.Info }, { ".debug_str", dwarf.Str } });
	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto info = ReadDwarf(elf);
	CHECK(info.Problems.empty());
	REQUIRE(info.Units.size() == 1);
	auto const& unit = info.Units[0];
	CHECK(unit.Version == 4);
	CHECK(unit.Name == "widget.cpp");
	CHECK(unit.Producer == "GNU C++14 15.2.0 -g");
	CHECK(unit.CompDir == "/home/dev/src");
	CHECK(DwarfInfo::LanguageName(unit.Language) == L"C++14");
	CHECK(unit.LowPc == 0x401000);
	CHECK(unit.HighPc == 0x401100);
	CHECK(unit.Functions == 2);
	REQUIRE(info.Functions.size() == 2);
	auto const& add = info.Functions[0];
	CHECK(add.Name == "add");
	CHECK(add.LinkageName == "_Z3addii");
	CHECK(add.LowPc == 0x401000);
	CHECK(add.HighPc == 0x401020);
	CHECK(add.External);
	CHECK(add.Line == 7);
	// the definition has the names of its declaration
	auto const& run = info.Functions[1];
	CHECK(run.Name == "run");
	CHECK(run.LinkageName == "_ZN6Widget3runEv");
	CHECK(run.LowPc == 0x401020);
	CHECK(run.HighPc == 0x401050);
	REQUIRE(info.Sections.size() == 3);
	CHECK(info.Sections[0].Compression.empty());
}

namespace {
	void Sleb(ByteWriter& w, int64_t v) {
		for (bool more = true; more; ) {
			uint8_t b = v & 0x7F;
			v >>= 7;
			more = !((v == 0 && !(b & 0x40)) || (v == -1 && (b & 0x40)));
			w.U8(b | (more ? 0x80 : 0));
		}
	}

	// the entries of a DWARF 4 unit, which refer to each other by labels (resolved when it is done)
	struct Entries {
		ByteWriter Body;
		std::map<std::string, uint32_t> Labels;
		std::vector<std::pair<size_t, std::string>> Refs;

		// version 4: abbreviations at 0, addresses of 8 bytes (version 5: a compile unit)
		explicit Entries(uint16_t version = 4) {
			if (version >= 5)
				Body.U16(version).U8(1).U8(8).U32(0);
			else
				Body.U16(version).U32(0).U8(8);
		}
		Entries& Entry(uint8_t abbrev, char const* label = nullptr) {
			if (label)
				Labels[label] = (uint32_t)(4 + Body.Bytes.size());	// from the start of the unit
			Uleb(Body, abbrev);
			return *this;
		}
		Entries& Name(std::string_view s) { CString(Body, s); return *this; }
		Entries& U8(uint8_t v) { Body.U8(v); return *this; }
		Entries& Ref(std::string label) { Refs.emplace_back(Body.Bytes.size(), std::move(label)); Body.U32(0); return *this; }
		// an expression: DW_OP_fbreg N, DW_OP_call_frame_cfa, DW_OP_addr A
		Entries& Fbreg(int64_t n) {
			ByteWriter e;
			e.U8(0x91);
			Sleb(e, n);
			Uleb(Body, e.Bytes.size());
			Body.Bytes.insert(Body.Bytes.end(), e.Bytes.begin(), e.Bytes.end());
			return *this;
		}
		Entries& Addr(uint64_t a) { Uleb(Body, 9); Body.U8(0x03); U64(Body, a); return *this; }
		Entries& Expr(std::initializer_list<uint8_t> bytes) { Uleb(Body, bytes.size()); for (auto b : bytes) Body.U8(b); return *this; }
		Entries& End() { Body.U8(0); return *this; }
		Bytes Done() {
			for (auto const& [at, label] : Refs) {
				auto offset = Labels.at(label);
				memcpy(Body.Bytes.data() + at, &offset, 4);
			}
			ByteWriter info;
			info.U32((uint32_t)Body.Bytes.size());
			info.Bytes.insert(info.Bytes.end(), Body.Bytes.begin(), Body.Bytes.end());
			return info.Bytes;
		}
	};

	// an abbreviation: its code, tag, whether it has children, and its attributes (name, form)
	void Abbrev(ByteWriter& a, uint8_t code, uint16_t tag, bool children, std::initializer_list<std::pair<uint16_t, uint16_t>> attributes) {
		Uleb(a, code);
		Uleb(a, tag);
		a.U8(children ? 1 : 0);
		for (auto [name, form] : attributes) {
			Uleb(a, name);
			Uleb(a, form);
		}
		a.U8(0);
		a.U8(0);
	}
}

// The types of the DWARF, the prototypes of the functions, their parameters and variables on the stack, the global variables
TEST_CASE("The types and variables of DWARF", "[elf][dwarf]") {
	enum : uint16_t { Name = 0x03, ByteSize = 0x0B, BitSize = 0x0D, ConstValue = 0x1C, UpperBound = 0x2F, MemberLocation = 0x38,
		Declaration = 0x3C, Encoding = 0x3E, FrameBase = 0x40, Type = 0x49, DataBitOffset = 0x6B, LowPc = 0x11, HighPc = 0x12,
		Location = 0x02 };
	enum : uint16_t { String = 0x08, Data1 = 0x0B, Data4 = 0x06, Sdata = 0x0D, Ref4 = 0x13, Addr = 0x01, Exprloc = 0x18, FlagPresent = 0x19 };
	ByteWriter a;
	Abbrev(a, 1, 0x11, true, { { Name, String } });
	Abbrev(a, 2, 0x24, false, { { Name, String }, { ByteSize, Data1 }, { Encoding, Data1 } });
	Abbrev(a, 3, 0x0F, false, { { Type, Ref4 } });
	Abbrev(a, 4, 0x26, false, { { Type, Ref4 } });
	Abbrev(a, 5, 0x13, true, { { Name, String }, { ByteSize, Data1 } });
	Abbrev(a, 6, 0x0D, false, { { Name, String }, { Type, Ref4 }, { MemberLocation, Data1 } });
	Abbrev(a, 7, 0x0D, false, { { Name, String }, { Type, Ref4 }, { BitSize, Data1 }, { DataBitOffset, Data1 } });
	Abbrev(a, 8, 0x16, false, { { Name, String }, { Type, Ref4 } });
	Abbrev(a, 9, 0x01, true, { { Type, Ref4 } });
	Abbrev(a, 10, 0x21, false, { { UpperBound, Data1 } });
	Abbrev(a, 11, 0x04, true, { { Name, String }, { ByteSize, Data1 }, { Type, Ref4 } });
	Abbrev(a, 12, 0x28, false, { { Name, String }, { ConstValue, Sdata } });
	Abbrev(a, 13, 0x2E, true, { { Name, String }, { Type, Ref4 }, { LowPc, Addr }, { HighPc, Data4 }, { FrameBase, Exprloc } });
	Abbrev(a, 14, 0x05, false, { { Name, String }, { Type, Ref4 }, { Location, Exprloc } });
	Abbrev(a, 15, 0x34, false, { { Name, String }, { Type, Ref4 }, { Location, Exprloc } });
	Abbrev(a, 16, 0x0B, true, {});
	Abbrev(a, 17, 0x18, false, {});
	Abbrev(a, 18, 0x13, false, { { Name, String }, { Declaration, FlagPresent } });
	Abbrev(a, 19, 0x39, true, { { Name, String } });
	Abbrev(a, 20, 0x34, false, { { Name, String }, { Type, Ref4 }, { Location, 0x17 /* sec_offset */ } });
	a.U8(0);

	Entries e;
	e.Entry(1).Name("types.c");
	e.Entry(2, "int").Name("int").U8(4).U8(5);
	e.Entry(2, "char").Name("char").U8(1).U8(6);
	e.Entry(5, "Point").Name("Point").U8(12);
	e.Entry(6).Name("x").Ref("int").U8(0);
	e.Entry(6).Name("y").Ref("int").U8(4);
	e.Entry(7).Name("flags").Ref("int").U8(3).U8(67);		// 3 bits, from bit 67: the byte at 8, from its bit 3
	e.End();
	e.Entry(18, "Point decl").Name("Point");
	e.Entry(3, "Point*").Ref("Point decl");				// a pointer to the declaration: to the definition
	e.Entry(4, "const char").Ref("char");
	e.Entry(3, "const char*").Ref("const char");
	e.Entry(9, "int[2][3]").Ref("int");
	e.Entry(10).U8(1);
	e.Entry(10).U8(2);
	e.End();
	e.Entry(11, "Color").Name("Color").U8(4).Ref("int");
	e.Entry(12).Name("RED").U8(1);
	e.Entry(12).Name("BLUE").U8(0x7F);						// -1
	e.End();
	e.Entry(19).Name("geo");
	e.Entry(8).Name("Id").Ref("int");
	e.End();
	e.Entry(13).Name("Move").Ref("int");
	U64(e.Body, 0x401000);
	e.Body.U32(0x40);
	e.Body.U8(1); e.Body.U8(0x9C);							// DW_OP_call_frame_cfa
	e.Entry(14).Name("p").Ref("Point*").Fbreg(-24);
	e.Entry(17);
	e.Entry(15).Name("matrix").Ref("int[2][3]").Fbreg(-48);
	e.Entry(16);
	e.Entry(15).Name("i").Ref("int").Fbreg(-20);
	e.End();
	e.Entry(20).Name("count").Ref("int");								// in places that change: .debug_loc
	e.Body.U32(0);
	e.Entry(15).Name("reg").Ref("int").Expr({ 0x53 });				// in RBX
	e.Entry(15).Name("counter").Ref("int").Addr(0x404000);	// a static variable of the function
	e.End();
	e.Entry(15).Name("g").Ref("const char*").Addr(0x405000);
	e.End();
	// the places of count: RAX, the stack, RBX (relative to a base address)
	ByteWriter loc;
	U64(loc, ~0ULL); U64(loc, 0x401000);
	U64(loc, 0x4); U64(loc, 0x10); loc.U16(1); loc.U8(0x50);
	U64(loc, 0x10); U64(loc, 0x20); loc.U16(2); loc.U8(0x91); Sleb(loc, -28);
	U64(loc, 0x20); U64(loc, 0x30); loc.U16(1); loc.U8(0x53);
	U64(loc, 0); U64(loc, 0);
	auto data = BuildElf({ { ".debug_abbrev", a.Bytes }, { ".debug_info", e.Done() }, { ".debug_loc", loc.Bytes } });

	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto info = ReadDwarf(elf);
	CHECK(info.Problems.empty());

	auto point = info.TypeByName("Point");
	auto pt = info.TypeOf(point);
	REQUIRE(pt);
	CHECK(pt->Kind == DwarfTypeKind::Struct);
	CHECK(!pt->Declaration);
	CHECK(pt->Size == 12);
	REQUIRE(pt->Fields.size() == 3);
	CHECK(pt->Fields[1].Name == "y");
	CHECK(pt->Fields[1].Offset == 4);
	CHECK(info.TypeOf(pt->Fields[1].Type)->Name == "int");
	CHECK(pt->Fields[2].Bits == 3);
	CHECK(pt->Fields[2].Offset == 8);
	CHECK(pt->Fields[2].BitPosition == 3);

	auto color = info.TypeOf(info.TypeByName("Color"));
	REQUIRE(color);
	CHECK(color->Kind == DwarfTypeKind::Enum);
	CHECK(color->Signed);
	REQUIRE(color->Values.size() == 2);
	CHECK(color->Values[1] == std::pair<std::string, uint64_t>{ "BLUE", (uint64_t)-1 });
	auto id = info.TypeOf(info.TypeByName("geo::Id"));
	REQUIRE(id);
	CHECK(id->Kind == DwarfTypeKind::Typedef);
	CHECK(TypeText(info, id->Target) == "int");

	REQUIRE(info.Functions.size() == 1);
	auto move = info.FunctionAt(0x401000);
	REQUIRE(move);
	CHECK(TypeText(info, move->Type) == "int (struct Point *, ...)");
	CHECK(info.TypeOf(info.TypeOf(move->Type)->Parameters[0])->Target == point);
	REQUIRE(move->Parameters.size() == 1);
	CHECK(move->Parameters[0].Name == "p");
	CHECK(move->Parameters[0].OnStack);
	CHECK(move->Parameters[0].CfaOffset == -24);
	REQUIRE(move->Locals.size() == 4);
	CHECK(move->Locals[0].Name == "matrix");
	CHECK(TypeText(info, move->Locals[0].Type) == "int[3][2]");		// (an array of 2 of int[3])
	CHECK(info.TypeOf(move->Locals[0].Type)->Count == 2);
	CHECK(move->Locals[0].CfaOffset == -48);
	CHECK(move->Locals[1].Name == "i");				// (of a block)
	CHECK(move->Locals[1].CfaOffset == -20);
	auto const& count = move->Locals[2];
	CHECK(count.Name == "count");
	CHECK(count.OnStack);
	CHECK(count.CfaOffset == -28);
	REQUIRE(count.InRegisters.size() == 2);
	CHECK((count.InRegisters[0].Begin == 0x401004 && count.InRegisters[0].End == 0x401010 && count.InRegisters[0].Register == 0));
	CHECK((count.InRegisters[1].Begin == 0x401020 && count.InRegisters[1].End == 0x401030 && count.InRegisters[1].Register == 3));
	// in a register throughout the function
	auto const& reg = move->Locals[3];
	CHECK(!reg.OnStack);
	REQUIRE(reg.InRegisters.size() == 1);
	CHECK((reg.InRegisters[0].Begin == 0x401000 && reg.InRegisters[0].End == 0x401040 && reg.InRegisters[0].Register == 3));

	REQUIRE(info.Globals.size() == 2);
	CHECK(info.Globals[0].Name == "counter");
	CHECK(info.Globals[0].Address == 0x404000);
	CHECK(info.Globals[1].Name == "g");
	CHECK(TypeText(info, info.Globals[1].Type) == "char *");
}

// DWARF 5's location lists (.debug_loclists), by an index (DW_FORM_loclistx) in the offsets after the table's header; the
// view pairs of GCC before entries
TEST_CASE("DWARF 5: location lists", "[elf][dwarf]") {
	ByteWriter a;
	// the unit: low_pc (the base of the lists' offset pairs), loclists_base
	Abbrev(a, 1, 0x11, true, { { 0x11, 0x01 }, { 0x8C, 0x17 } });
	// a function: name, low_pc, high_pc, frame_base
	Abbrev(a, 2, 0x2E, true, { { 0x03, 0x08 }, { 0x11, 0x01 }, { 0x12, 0x06 }, { 0x40, 0x18 } });
	Abbrev(a, 3, 0x24, false, { { 0x03, 0x08 }, { 0x0B, 0x0B }, { 0x3E, 0x0B } });
	// a parameter: name, type, location (loclistx)
	Abbrev(a, 4, 0x05, false, { { 0x03, 0x08 }, { 0x49, 0x13 }, { 0x02, 0x22 } });
	a.U8(0);

	Entries e(5);
	e.Entry(1);
	U64(e.Body, 0x401000);
	e.Body.U32(12);									// the offsets, after the header of .debug_loclists
	e.Entry(3, "int").Name("int").U8(4).U8(5);
	e.Entry(2).Name("run");
	U64(e.Body, 0x401000);
	e.Body.U32(0x40);
	e.Expr({ 0x9C });
	e.Entry(4).Name("n").Ref("int");
	Uleb(e.Body, 0);								// the first list
	e.End();
	e.End();

	ByteWriter lists;
	ByteWriter body;
	body.U16(5).U8(8).U8(0).U32(1);					// version, address size, segment selector size, 1 offset
	body.U32(4);									// the list: 4 bytes after the offsets
	body.U8(9); Uleb(body, 0); Uleb(body, 1);		// DW_LLE_GNU_view_pair
	body.U8(4); Uleb(body, 0x4); Uleb(body, 0x10); Uleb(body, 1); body.U8(0x55);	// DW_LLE_offset_pair: RDI
	body.U8(6); U64(body, 0x402000);				// DW_LLE_base_address
	body.U8(4); Uleb(body, 0); Uleb(body, 8); Uleb(body, 1); body.U8(0x53);		// RBX
	body.U8(8); U64(body, 0x401030); Uleb(body, 4); Uleb(body, 1); body.U8(0x56);	// DW_LLE_start_length: RBP
	body.U8(4); Uleb(body, 0); Uleb(body, 4); Uleb(body, 3); body.U8(0x9F); body.U8(0x30); body.U8(0x9F);	// a value: not a place
	body.U8(0);										// DW_LLE_end_of_list
	lists.U32((uint32_t)body.Bytes.size());
	lists.Bytes.insert(lists.Bytes.end(), body.Bytes.begin(), body.Bytes.end());

	auto data = BuildElf({ { ".debug_abbrev", a.Bytes }, { ".debug_info", e.Done() }, { ".debug_loclists", lists.Bytes } });
	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto info = ReadDwarf(elf);
	CHECK(info.Problems.empty());
	auto run = info.FunctionAt(0x401000);
	REQUIRE(run);
	REQUIRE(run->Parameters.size() == 1);
	auto const& n = run->Parameters[0];
	CHECK(n.Name == "n");
	CHECK(!n.OnStack);
	REQUIRE(n.InRegisters.size() == 3);
	CHECK((n.InRegisters[0].Begin == 0x401004 && n.InRegisters[0].End == 0x401010 && n.InRegisters[0].Register == 5));
	CHECK((n.InRegisters[1].Begin == 0x402000 && n.InRegisters[1].End == 0x402008 && n.InRegisters[1].Register == 3));
	CHECK((n.InRegisters[2].Begin == 0x401030 && n.InRegisters[2].End == 0x401034 && n.InRegisters[2].Register == 6));
}

TEST_CASE("DWARF 5: string and address indices", "[elf][dwarf]") {
	ByteWriter str;
	str.U8(0);
	auto unitName = (uint32_t)str.Bytes.size();
	CString(str, "main.c");
	auto fnName = (uint32_t)str.Bytes.size();
	CString(str, "main");

	// the offsets of the strings, after the header (8 bytes): the base of the unit
	ByteWriter offsets;
	offsets.U32(4 + 8).U16(5).U16(0).U32(unitName).U32(fnName);
	ByteWriter addr;
	addr.U32(4 + 16).U16(5).U8(8).U8(0);
	U64(addr, 0x1130);
	U64(addr, 0x1140);

	ByteWriter a;
	// 1: unit: name strx1, str_offsets_base sec_offset, addr_base sec_offset, low_pc addrx, high_pc data4, language data2
	Uleb(a, 1); Uleb(a, 0x11); a.U8(1);
	Uleb(a, 0x03); Uleb(a, 0x25); Uleb(a, 0x72); Uleb(a, 0x17); Uleb(a, 0x73); Uleb(a, 0x17);
	Uleb(a, 0x11); Uleb(a, 0x1B); Uleb(a, 0x12); Uleb(a, 0x06); Uleb(a, 0x13); Uleb(a, 0x05); a.U8(0); a.U8(0);
	// 2: function: name strx1, low_pc addrx1, high_pc data4 (implicit_const: no data)
	Uleb(a, 2); Uleb(a, 0x2E); a.U8(0);
	Uleb(a, 0x03); Uleb(a, 0x25); Uleb(a, 0x11); Uleb(a, 0x29); Uleb(a, 0x12); Uleb(a, 0x21); a.U8(0x10); a.U8(0); a.U8(0);
	a.U8(0);

	ByteWriter body;
	body.U16(5).U8(1).U8(8).U32(0);		// version, DW_UT_compile, address size, abbreviations
	Uleb(body, 1);
	body.U8(0);			// the first string
	body.U32(8);		// the base of the string offsets
	body.U32(8);		// the base of the addresses
	Uleb(body, 0);		// the first address
	body.U32(0x40);
	body.U16(0x1D);		// C11
	Uleb(body, 2);
	body.U8(1);			// the second string
	body.U8(1);			// the second address
	body.U8(0);
	ByteWriter info;
	info.U32((uint32_t)body.Bytes.size());
	info.Bytes.insert(info.Bytes.end(), body.Bytes.begin(), body.Bytes.end());

	auto data = BuildElf({ { ".debug_abbrev", a.Bytes }, { ".debug_info", info.Bytes }, { ".debug_str", str.Bytes },
		{ ".debug_str_offsets", offsets.Bytes }, { ".debug_addr", addr.Bytes } });
	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto dwarf = ReadDwarf(elf);
	CHECK(dwarf.Problems.empty());
	REQUIRE(dwarf.Units.size() == 1);
	CHECK(dwarf.Units[0].Version == 5);
	CHECK(dwarf.Units[0].Name == "main.c");
	CHECK(dwarf.Units[0].LowPc == 0x1130);
	CHECK(dwarf.Units[0].HighPc == 0x1170);
	CHECK(DwarfInfo::LanguageName(dwarf.Units[0].Language) == L"C11");
	REQUIRE(dwarf.Functions.size() == 1);
	CHECK(dwarf.Functions[0].Name == "main");
	CHECK(dwarf.Functions[0].LowPc == 0x1140);
	CHECK(dwarf.Functions[0].HighPc == 0x1150);	// the implicit constant
}

TEST_CASE("Compressed DWARF sections", "[elf][dwarf]") {
	auto dwarf = BuildDwarf4();
	// Elf64_Chdr: ELFCOMPRESS_ZLIB, reserved, the size, the alignment; then the zlib stream
	uLongf size = compressBound((uLong)dwarf.Info.size());
	Bytes compressed(size);
	REQUIRE(compress(compressed.data(), &size, dwarf.Info.data(), (uLong)dwarf.Info.size()) == Z_OK);
	compressed.resize(size);
	ByteWriter z;
	z.U32(1).U32(0);
	U64(z, dwarf.Info.size());
	U64(z, 1);
	z.Bytes.insert(z.Bytes.end(), compressed.begin(), compressed.end());

	auto data = BuildElf({ { ".debug_abbrev", dwarf.Abbrev }, { ".debug_info", z.Bytes, 0x800 }, { ".debug_str", dwarf.Str } });
	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto info = ReadDwarf(elf);
	CHECK(info.Problems.empty());
	REQUIRE(info.Units.size() == 1);
	CHECK(info.Functions.size() == 2);
	auto section = std::ranges::find(info.Sections, std::string(".debug_info"), &DwarfSection::Name);
	REQUIRE(section != info.Sections.end());
	CHECK(section->Compression == L"zlib");
	CHECK(section->UncompressedSize == dwarf.Info.size());

	SECTION("damaged") {
		auto bad = data;
		auto at = std::search(bad.begin(), bad.end(), compressed.begin(), compressed.begin() + 4) - bad.begin();
		bad[at + 4] ^= 0xFF;
		bad[at + 5] ^= 0xFF;
		ElfFile damaged;
		REQUIRE(damaged.Parse(AsBytes(bad)));
		auto d = ReadDwarf(damaged);
		CHECK(d.Units.empty());
		CHECK_FALSE(d.Problems.empty());
	}
}

TEST_CASE("Damaged DWARF is read as far as it goes", "[elf][dwarf]") {
	auto dwarf = BuildDwarf4();
	// every truncation of .debug_info and .debug_abbrev: no crash
	for (size_t n = 0; n < dwarf.Info.size(); n++) {
		Bytes info(dwarf.Info.begin(), dwarf.Info.begin() + n);
		auto data = BuildElf({ { ".debug_abbrev", dwarf.Abbrev }, { ".debug_info", info }, { ".debug_str", dwarf.Str } });
		ElfFile elf;
		REQUIRE(elf.Parse(AsBytes(data)));
		(void)ReadDwarf(elf);
	}
	for (size_t n = 0; n < dwarf.Abbrev.size(); n++) {
		Bytes abbrev(dwarf.Abbrev.begin(), dwarf.Abbrev.begin() + n);
		auto data = BuildElf({ { ".debug_abbrev", abbrev }, { ".debug_info", dwarf.Info }, { ".debug_str", dwarf.Str } });
		ElfFile elf;
		REQUIRE(elf.Parse(AsBytes(data)));
		(void)ReadDwarf(elf);
	}
}

TEST_CASE("The link to the debug file", "[elf][dwarf]") {
	ByteWriter link;
	CString(link, "app.debug");
	link.Align(4);
	link.U32(0x12345678);
	auto data = BuildElf({ { ".gnu_debuglink", link.Bytes } });
	ElfFile elf;
	REQUIRE(elf.Parse(AsBytes(data)));
	auto l = ReadDebugLink(elf);
	CHECK(l.Present);
	CHECK(l.File == "app.debug");
	CHECK(l.Crc == 0x12345678);
	CHECK(ReadDwarf(elf).Empty());

	// next to the file, in .debug; in a WSL distribution, in /usr/lib/debug too
	auto local = DebugFileCandidates(L"C:\\bin\\app", l, "");
	REQUIRE(local.size() == 2);
	CHECK(local[0] == L"C:\\bin\\app.debug");
	CHECK(local[1] == L"C:\\bin\\.debug\\app.debug");
	auto wsl = DebugFileCandidates(L"\\\\wsl.localhost\\Ubuntu\\usr\\bin\\app", l, "abcdef0123");
	CHECK(std::ranges::find(wsl, L"\\\\wsl.localhost\\Ubuntu\\usr\\lib\\debug\\.build-id\\ab\\cdef0123.debug") != wsl.end());
	CHECK(std::ranges::find(wsl, L"\\\\wsl.localhost\\Ubuntu\\usr\\lib\\debug\\usr\\bin\\app.debug") != wsl.end());
	CHECK(DebugFileCandidates(L"C:\\bin\\app", {}, "abcd").empty());

	// the CRC of GNU debuglink is the usual CRC-32
	Bytes text{ '1', '2', '3', '4', '5', '6', '7', '8', '9' };
	CHECK(Crc32(AsBytes(text)) == 0xCBF43926);
}

// A file to look at: TOTALPE_ELF_DWARF=<path> PECore.Tests "[.dwarfdump]"
TEST_CASE("Dump the debug information of an ELF file", "[.dwarfdump]") {
	wchar_t path[MAX_PATH];
	if (::GetEnvironmentVariableW(L"TOTALPE_ELF_DWARF", path, MAX_PATH) == 0)
		SKIP("TOTALPE_ELF_DWARF is not set");
	ElfFile elf;
	REQUIRE(elf.Open(path));
	auto info = LoadElfDebugInfo(elf);
	printf("link: %s crc %08X present %d\ndebug file: %s\n", info.Link.File.c_str(), info.Link.Crc, info.Link.Present, Narrow(info.DebugFile).c_str());
	for (auto const& s : info.Searched)
		printf("searched: %s\n", Narrow(s).c_str());
	for (auto const& s : info.Dwarf.Sections)
		printf("section %s %llu -> %llu %s\n", s.Name.c_str(), s.Size, s.UncompressedSize, Narrow(s.Compression).c_str());
	for (auto const& p : info.Dwarf.Problems)
		printf("problem: %s\n", Narrow(p).c_str());
	printf("%zu units, %zu functions\n", info.Dwarf.Units.size(), info.Dwarf.Functions.size());
	for (size_t i = 0; i < info.Dwarf.Units.size() && i < 4; i++) {
		auto const& u = info.Dwarf.Units[i];
		printf("unit v%u %s | %s | %s | %s | %llX-%llX | %u functions\n", u.Version, u.Name.c_str(), u.Producer.c_str(), u.CompDir.c_str(),
			Narrow(DwarfInfo::LanguageName(u.Language)).c_str(), u.LowPc, u.HighPc, u.Functions);
	}
	printf("%zu types\n", info.Dwarf.Types.size());
	for (size_t i = 0; i < info.Dwarf.Functions.size() && i < 25; i++) {
		auto const& f = info.Dwarf.Functions[i];
		printf("fn %llX-%llX %s | %s | line %u | %s\n", f.LowPc, f.HighPc, f.Name.c_str(), f.LinkageName.c_str(), f.Line,
			TypeText(info.Dwarf, f.Type).c_str());
		for (auto const* list : { &f.Parameters, &f.Locals })
			for (auto const& v : *list) {
				std::string registers;
				for (auto const& r : v.InRegisters)
					registers += std::format(" r{} {:X}-{:X}", r.Register, r.Begin, r.End);
				printf("   %s %s %s%s @ %s%s\n", list == &f.Parameters ? "param" : "local", TypeText(info.Dwarf, v.Type).c_str(), v.Name.c_str(),
					v.Artificial ? " (artificial)" : "", v.OnStack ? std::format("CFA{:+}", v.CfaOffset).c_str() : "?", registers.c_str());
			}
	}
	for (size_t i = 0; i < info.Dwarf.Types.size(); i++)
		if (auto const& t = info.Dwarf.Types[i]; (t.Kind == DwarfTypeKind::Struct || t.Kind == DwarfTypeKind::Enum) && !t.Name.empty() && !t.Declaration) {
			printf("%s (%u bytes)\n", TypeText(info.Dwarf, (uint32_t)i + 1).c_str(), t.Size);
			for (auto const& f : t.Fields)
				printf("   +%u %s %s%s\n", f.Offset, TypeText(info.Dwarf, f.Type).c_str(), f.Name.c_str(),
					f.Bits ? std::format(" : {} (bit {})", f.Bits, f.BitPosition).c_str() : "");
			for (auto const& [n, v] : t.Values)
				printf("   %s = %lld\n", n.c_str(), (long long)v);
		}
}
