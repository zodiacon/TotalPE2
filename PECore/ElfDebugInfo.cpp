#include "pch.h"
#include "ElfDebugInfo.h"
#include "ElfFile.h"
#include <filesystem>
#include <map>
#include <zlib.h>

namespace {
	// DWARF constants
	enum : uint32_t {
		DW_TAG_compile_unit = 0x11, DW_TAG_subprogram = 0x2E, DW_TAG_partial_unit = 0x3C, DW_TAG_skeleton_unit = 0x4A,
		DW_TAG_array_type = 0x01, DW_TAG_class_type = 0x02, DW_TAG_enumeration_type = 0x04, DW_TAG_formal_parameter = 0x05,
		DW_TAG_lexical_block = 0x0B, DW_TAG_member = 0x0D, DW_TAG_pointer_type = 0x0F, DW_TAG_reference_type = 0x10,
		DW_TAG_structure_type = 0x13, DW_TAG_subroutine_type = 0x15, DW_TAG_typedef = 0x16, DW_TAG_union_type = 0x17,
		DW_TAG_unspecified_parameters = 0x18, DW_TAG_inheritance = 0x1C, DW_TAG_inlined_subroutine = 0x1D,
		DW_TAG_ptr_to_member_type = 0x1F, DW_TAG_subrange_type = 0x21, DW_TAG_base_type = 0x24, DW_TAG_const_type = 0x26,
		DW_TAG_enumerator = 0x28, DW_TAG_variable = 0x34, DW_TAG_volatile_type = 0x35, DW_TAG_restrict_type = 0x37,
		DW_TAG_namespace = 0x39, DW_TAG_unspecified_type = 0x3B, DW_TAG_rvalue_reference_type = 0x42,
		DW_TAG_atomic_type = 0x47, DW_TAG_immutable_type = 0x4B,

		DW_AT_location = 0x02, DW_AT_byte_size = 0x0B, DW_AT_bit_offset = 0x0C, DW_AT_bit_size = 0x0D,
		DW_AT_const_value = 0x1C, DW_AT_upper_bound = 0x2F, DW_AT_artificial = 0x34, DW_AT_count = 0x37,
		DW_AT_data_member_location = 0x38, DW_AT_declaration = 0x3C, DW_AT_encoding = 0x3E, DW_AT_frame_base = 0x40,
		DW_AT_type = 0x49, DW_AT_data_bit_offset = 0x6B, DW_AT_loclists_base = 0x8C,

		DW_ATE_boolean = 0x02, DW_ATE_float = 0x04, DW_ATE_signed = 0x05, DW_ATE_signed_char = 0x06, DW_ATE_unsigned = 0x07,
		DW_ATE_unsigned_char = 0x08, DW_ATE_UTF = 0x10,

		DW_OP_plus_uconst = 0x23, DW_OP_fbreg = 0x91, DW_OP_call_frame_cfa = 0x9C,

		DW_AT_name = 0x03, DW_AT_low_pc = 0x11, DW_AT_high_pc = 0x12, DW_AT_language = 0x13, DW_AT_comp_dir = 0x1B,
		DW_AT_producer = 0x25, DW_AT_abstract_origin = 0x31, DW_AT_decl_line = 0x3B, DW_AT_external = 0x3F,
		DW_AT_specification = 0x47, DW_AT_linkage_name = 0x6E, DW_AT_str_offsets_base = 0x72, DW_AT_addr_base = 0x73,
		DW_AT_MIPS_linkage_name = 0x2007, DW_AT_GNU_addr_base = 0x2133,

		DW_FORM_addr = 0x01, DW_FORM_block2 = 0x03, DW_FORM_block4 = 0x04, DW_FORM_data2 = 0x05, DW_FORM_data4 = 0x06,
		DW_FORM_data8 = 0x07, DW_FORM_string = 0x08, DW_FORM_block = 0x09, DW_FORM_block1 = 0x0A, DW_FORM_data1 = 0x0B,
		DW_FORM_flag = 0x0C, DW_FORM_sdata = 0x0D, DW_FORM_strp = 0x0E, DW_FORM_udata = 0x0F, DW_FORM_ref_addr = 0x10,
		DW_FORM_ref1 = 0x11, DW_FORM_ref2 = 0x12, DW_FORM_ref4 = 0x13, DW_FORM_ref8 = 0x14, DW_FORM_ref_udata = 0x15,
		DW_FORM_indirect = 0x16, DW_FORM_sec_offset = 0x17, DW_FORM_exprloc = 0x18, DW_FORM_flag_present = 0x19,
		DW_FORM_strx = 0x1A, DW_FORM_addrx = 0x1B, DW_FORM_ref_sup4 = 0x1C, DW_FORM_strp_sup = 0x1D, DW_FORM_data16 = 0x1E,
		DW_FORM_line_strp = 0x1F, DW_FORM_ref_sig8 = 0x20, DW_FORM_implicit_const = 0x21, DW_FORM_loclistx = 0x22,
		DW_FORM_rnglistx = 0x23, DW_FORM_ref_sup8 = 0x24, DW_FORM_strx1 = 0x25, DW_FORM_strx2 = 0x26, DW_FORM_strx3 = 0x27,
		DW_FORM_strx4 = 0x28, DW_FORM_addrx1 = 0x29, DW_FORM_addrx2 = 0x2A, DW_FORM_addrx3 = 0x2B, DW_FORM_addrx4 = 0x2C,
		DW_FORM_GNU_addr_index = 0x1F01, DW_FORM_GNU_str_index = 0x1F02, DW_FORM_GNU_ref_alt = 0x1F20, DW_FORM_GNU_strp_alt = 0x1F21,
	};

	constexpr uint64_t SHF_COMPRESSED = 0x800;

	std::wstring Widen(std::string const& s) {
		return std::wstring(s.begin(), s.end());
	}

	// reads the data of a section, in the byte order of the file; reading past the end gives zeros and sets Bad
	struct Reader {
		std::span<const std::byte> Data;
		bool Big{ false };
		size_t Pos{ 0 };
		bool Bad{ false };

		bool Has(size_t n) const { return Pos <= Data.size() && Data.size() - Pos >= n; }

		uint64_t Unsigned(size_t n) {
			if (!Has(n)) {
				Bad = true;
				Pos = Data.size();
				return 0;
			}
			uint64_t value = 0;
			for (size_t i = 0; i < n; i++) {
				auto b = std::to_integer<uint64_t>(Data[Pos + i]);
				value |= Big ? b << ((n - 1 - i) * 8) : b << (i * 8);
			}
			Pos += n;
			return value;
		}
		uint8_t U8() { return (uint8_t)Unsigned(1); }
		uint16_t U16() { return (uint16_t)Unsigned(2); }
		uint32_t U32() { return (uint32_t)Unsigned(4); }
		uint64_t U64() { return Unsigned(8); }

		uint64_t Uleb() {
			uint64_t value = 0;
			for (int shift = 0; ; shift += 7) {
				if (!Has(1)) {
					Bad = true;
					return value;
				}
				auto b = std::to_integer<uint8_t>(Data[Pos++]);
				if (shift < 64)
					value |= (uint64_t)(b & 0x7F) << shift;
				if (!(b & 0x80))
					return value;
			}
		}

		int64_t Sleb() {
			int64_t value = 0;
			int shift = 0;
			uint8_t b;
			do {
				if (!Has(1)) {
					Bad = true;
					return value;
				}
				b = std::to_integer<uint8_t>(Data[Pos++]);
				if (shift < 64)
					value |= (int64_t)(b & 0x7F) << shift;
				shift += 7;
			} while (b & 0x80);
			if (shift < 64 && (b & 0x40))
				value |= -((int64_t)1 << shift);
			return value;
		}

		std::string String() {
			size_t start = Pos;
			while (Pos < Data.size() && Data[Pos] != std::byte{ 0 })
				Pos++;
			std::string s((const char*)Data.data() + start, Pos - start);
			if (Pos < Data.size())
				Pos++;
			else
				Bad = true;
			return s;
		}

		void Skip(uint64_t n) {
			if (!Has((size_t)std::min<uint64_t>(n, SIZE_MAX)))
				Bad = true, Pos = Data.size();
			else
				Pos += (size_t)n;
		}
	};

	std::string StringAt(std::span<const std::byte> data, uint64_t offset) {
		if (offset >= data.size())
			return {};
		auto p = (const char*)data.data() + offset;
		return std::string(p, strnlen(p, data.size() - (size_t)offset));
	}

	struct AttributeSpec {
		uint32_t Name, Form;
		int64_t Implicit;
	};

	struct Abbreviation {
		uint32_t Tag{};
		bool Children{};
		std::vector<AttributeSpec> Attributes;
	};

	using AbbreviationTable = std::map<uint64_t, Abbreviation>;

	// what an attribute is: a constant, an address, a string... or something to resolve once the bases of the unit are known
	struct Value {
		enum Kind { None, Constant, Address, String, StringIndex, AddressIndex, Reference, Flag, Block, LocListIndex } Type{ None };
		uint64_t U{};
		std::string Text;		// of a string; the bytes of a block (an expression: a location)
		uint32_t Form{};
	};

	class DwarfReader {
	public:
		DwarfReader(ElfFile const& elf, DwarfInfo& info) : m_Elf(elf), m_Info(info) {}

		void Read() {
			m_DebugInfo = Section("info");
			if (m_DebugInfo.empty())
				return;
			m_Abbrev = Section("abbrev");
			m_Str = Section("str");
			m_LineStr = Section("line_str");
			m_StrOffsets = Section("str_offsets");
			m_Addr = Section("addr");
			m_Loc = Section("loc");
			m_Loclists = Section("loclists");
			ReadUnits();
			ResolveNames();
			ResolveTypes();
			std::ranges::sort(m_Info.Functions, {}, &DwarfFunction::LowPc);
		}

	private:
		// a .debug_ (or .zdebug_) section, uncompressed
		std::vector<std::byte> Section(char const* name) {
			auto const& sections = m_Elf.Sections();
			for (size_t i = 0; i < sections.size(); i++) {
				auto const& s = sections[i];
				bool z = s.Name == std::string(".zdebug_") + name;
				if (s.Name != std::string(".debug_") + name && !z)
					continue;
				auto data = m_Elf.SectionData(i);
				DwarfSection info{ s.Name, data.size(), data.size() };
				std::vector<std::byte> result;
				if (s.Flags & SHF_COMPRESSED) {
					// Elf32_Chdr / Elf64_Chdr: the type, the size of the data, its alignment
					Reader r{ data, m_Elf.BigEndian() };
					uint32_t type = r.U32();
					if (m_Elf.Is64())
						r.U32();
					uint64_t size = m_Elf.Is64() ? r.U64() : r.U32();
					r.Skip(m_Elf.Is64() ? 8 : 4);
					info.UncompressedSize = size;
					if (type == 1) {
						info.Compression = L"zlib";
						result = Inflate(data.subspan(std::min(r.Pos, data.size())), size, s.Name);
					}
					else
						m_Info.Problems.push_back(std::format(L"{} is compressed with {}, which is not supported", Widen(s.Name),
							type == 2 ? L"zstd" : std::format(L"method {}", type)));
				}
				else if (z) {
					// "ZLIB", the size in big endian, the zlib stream
					Reader r{ data, true };
					r.Skip(4);
					uint64_t size = r.U64();
					info.UncompressedSize = size;
					info.Compression = L"zlib";
					if (data.size() >= 12 && memcmp(data.data(), "ZLIB", 4) == 0)
						result = Inflate(data.subspan(12), size, s.Name);
				}
				else
					result.assign(data.begin(), data.end());
				m_Info.Sections.push_back(std::move(info));
				return result;
			}
			return {};
		}

		std::vector<std::byte> Inflate(std::span<const std::byte> data, uint64_t size, std::string const& name) {
			if (size > 1ull << 31) {
				m_Info.Problems.push_back(std::format(L"{} is too large to decompress", Widen(name)));
				return {};
			}
			std::vector<std::byte> out((size_t)size);
			uLongf outSize = (uLongf)size;
			if (uncompress((Bytef*)out.data(), &outSize, (Bytef const*)data.data(), (uLong)data.size()) != Z_OK) {
				m_Info.Problems.push_back(std::format(L"{} could not be decompressed", Widen(name)));
				return {};
			}
			out.resize(outSize);
			return out;
		}

		AbbreviationTable const& Abbreviations(uint64_t offset) {
			auto it = m_Tables.find(offset);
			if (it != m_Tables.end())
				return it->second;
			auto& table = m_Tables[offset];
			Reader r{ m_Abbrev, m_Elf.BigEndian(), (size_t)std::min<uint64_t>(offset, m_Abbrev.size()) };
			while (!r.Bad) {
				auto code = r.Uleb();
				if (code == 0)
					break;
				Abbreviation a;
				a.Tag = (uint32_t)r.Uleb();
				a.Children = r.U8() != 0;
				while (!r.Bad) {
					auto name = (uint32_t)r.Uleb(), form = (uint32_t)r.Uleb();
					if (name == 0 && form == 0)
						break;
					int64_t implicit = form == DW_FORM_implicit_const ? r.Sleb() : 0;
					a.Attributes.push_back({ name, form, implicit });
				}
				table[code] = std::move(a);
			}
			return table;
		}

		struct Unit {
			uint64_t Start{}, End{};
			uint16_t Version{};
			uint8_t OffsetSize{ 4 }, AddressSize{ 8 };
			uint64_t StrOffsetsBase{}, AddrBase{}, LoclistsBase{};
			bool HasStrOffsetsBase{}, HasAddrBase{}, HasLoclistsBase{};
			uint64_t BaseAddress{};		// the unit's low PC: what the addresses of location lists are relative to
		};

		// where a variable is by an expression: in a register (DW_OP_regN, DW_OP_regx N), on the stack (DW_OP_fbreg N, with a
		// frame base that is known: by its offset from the CFA), or neither
		struct Place {
			int Register{ -1 };
			bool Stack{ false };
			int64_t Offset{};
		};

		static Place PlaceOf(std::string_view expression, int64_t frameBase) {
			Place place;
			Reader e{ std::span((std::byte const*)expression.data(), expression.size()) };
			auto op = e.U8();
			if (op >= 0x50 && op <= 0x6F) {		// DW_OP_reg0 - DW_OP_reg31
				if (e.Pos == e.Data.size())
					place.Register = op - 0x50;
			}
			else if (op == 0x90) {				// DW_OP_regx
				auto reg = e.Uleb();
				if (!e.Bad && e.Pos == e.Data.size() && reg < 0x10000)
					place.Register = (int)reg;
			}
			else if (op == DW_OP_fbreg && frameBase >= 0) {
				auto n = e.Sleb();
				if (!e.Bad && e.Pos == e.Data.size()) {
					place.Stack = true;
					place.Offset = n - frameBase;
				}
			}
			return place;
		}

		// The entries of a location list (of .debug_loclists, DWARF 5; of .debug_loc before): the range of addresses of
		// each, and its expression
		void LocationList(Value const& v, Unit const& u, std::function<void(uint64_t, uint64_t, std::string_view)> const& entry) {
			bool five = u.Version >= 5;
			auto const& data = five ? m_Loclists : m_Loc;
			uint64_t offset = v.U;
			if (v.Type == Value::LocListIndex) {
				// by its index in the offsets after the header of the unit's list table, relative to them
				uint64_t base = u.HasLoclistsBase ? u.LoclistsBase : (u.OffsetSize == 8 ? 20 : 12);
				Reader r{ data, m_Elf.BigEndian() };
				r.Pos = (size_t)std::min<uint64_t>(base + v.U * u.OffsetSize, data.size());
				offset = base + r.Unsigned(u.OffsetSize);
				if (r.Bad)
					return;
			}
			if (offset >= data.size())
				return;
			Reader r{ data, m_Elf.BigEndian(), (size_t)offset };
			uint64_t base = u.BaseAddress;
			auto expression = [&](size_t size) {
				if (!r.Has(size)) {
					r.Bad = true;
					return std::string_view();
				}
				std::string_view e((char const*)data.data() + r.Pos, size);
				r.Pos += size;
				return e;
			};
			auto address = [&](uint64_t index) {
				return Address(Value{ .Type = Value::AddressIndex, .U = index }, u);
			};
			for (int n = 0; n < 100000 && !r.Bad; n++) {
				if (!five) {
					uint64_t begin = r.Unsigned(u.AddressSize), end = r.Unsigned(u.AddressSize);
					if (begin == 0 && end == 0)
						return;
					if (begin == (u.AddressSize == 4 ? 0xFFFFFFFFULL : ~0ULL)) {	// a base address
						base = end;
						continue;
					}
					auto e = expression(r.U16());
					entry(base + begin, base + end, e);
					continue;
				}
				switch (r.U8()) {
					case 0:		// DW_LLE_end_of_list
						return;
					case 1:		// DW_LLE_base_addressx
						base = address(r.Uleb());
						break;
					case 2:		// DW_LLE_startx_endx
					{
						auto begin = address(r.Uleb()), end = address(r.Uleb());
						entry(begin, end, expression((size_t)r.Uleb()));
						break;
					}
					case 3:		// DW_LLE_startx_length
					{
						auto begin = address(r.Uleb());
						auto length = r.Uleb();
						entry(begin, begin + length, expression((size_t)r.Uleb()));
						break;
					}
					case 4:		// DW_LLE_offset_pair
					{
						auto begin = r.Uleb(), end = r.Uleb();
						entry(base + begin, base + end, expression((size_t)r.Uleb()));
						break;
					}
					case 5:		// DW_LLE_default_location (elsewhere: not a range)
						expression((size_t)r.Uleb());
						break;
					case 6:		// DW_LLE_base_address
						base = r.Unsigned(u.AddressSize);
						break;
					case 7:		// DW_LLE_start_end
					{
						auto begin = r.Unsigned(u.AddressSize), end = r.Unsigned(u.AddressSize);
						entry(begin, end, expression((size_t)r.Uleb()));
						break;
					}
					case 8:		// DW_LLE_start_length
					{
						auto begin = r.Unsigned(u.AddressSize);
						auto length = r.Uleb();
						entry(begin, begin + length, expression((size_t)r.Uleb()));
						break;
					}
					case 9:		// DW_LLE_GNU_view_pair (GCC's: the views of the next entry)
						r.Uleb();
						r.Uleb();
						break;
					default:
						return;
				}
			}
		}

		// a block: its bytes if it is small (an expression); a large one is skipped
		static void ReadBlock(Reader& r, uint64_t size, Value& v) {
			if (size <= 64 && r.Has((size_t)size)) {
				v.Type = Value::Block;
				v.Text.assign((char const*)r.Data.data() + r.Pos, (size_t)size);
			}
			r.Skip(size);
		}

		// false for a form that is not known (the rest of the unit cannot be read then)
		bool ReadValue(Reader& r, Unit const& u, uint32_t form, int64_t implicit, Value& v) {
			v.Form = form;
			switch (form) {
				case DW_FORM_addr: v.Type = Value::Address; v.U = r.Unsigned(u.AddressSize); break;
				case DW_FORM_block1: ReadBlock(r, r.U8(), v); break;
				case DW_FORM_block2: ReadBlock(r, r.U16(), v); break;
				case DW_FORM_block4: ReadBlock(r, r.U32(), v); break;
				case DW_FORM_block: case DW_FORM_exprloc: ReadBlock(r, r.Uleb(), v); break;
				case DW_FORM_data1: v.Type = Value::Constant; v.U = r.U8(); break;
				case DW_FORM_data2: v.Type = Value::Constant; v.U = r.U16(); break;
				case DW_FORM_data4: v.Type = Value::Constant; v.U = r.U32(); break;
				case DW_FORM_data8: v.Type = Value::Constant; v.U = r.U64(); break;
				case DW_FORM_data16: r.Skip(16); break;
				case DW_FORM_sdata: v.Type = Value::Constant; v.U = (uint64_t)r.Sleb(); break;
				case DW_FORM_udata: v.Type = Value::Constant; v.U = r.Uleb(); break;
				case DW_FORM_implicit_const: v.Type = Value::Constant; v.U = (uint64_t)implicit; break;
				case DW_FORM_string: v.Type = Value::String; v.Text = r.String(); break;
				case DW_FORM_strp: v.Type = Value::String; v.Text = StringAt(m_Str, r.Unsigned(u.OffsetSize)); break;
				case DW_FORM_line_strp: v.Type = Value::String; v.Text = StringAt(m_LineStr, r.Unsigned(u.OffsetSize)); break;
				case DW_FORM_strp_sup: case DW_FORM_GNU_strp_alt: r.Unsigned(u.OffsetSize); break;	// in another file
				case DW_FORM_strx: case DW_FORM_GNU_str_index: v.Type = Value::StringIndex; v.U = r.Uleb(); break;
				case DW_FORM_strx1: v.Type = Value::StringIndex; v.U = r.U8(); break;
				case DW_FORM_strx2: v.Type = Value::StringIndex; v.U = r.U16(); break;
				case DW_FORM_strx3: v.Type = Value::StringIndex; v.U = r.Unsigned(3); break;
				case DW_FORM_strx4: v.Type = Value::StringIndex; v.U = r.U32(); break;
				case DW_FORM_addrx: case DW_FORM_GNU_addr_index: v.Type = Value::AddressIndex; v.U = r.Uleb(); break;
				case DW_FORM_addrx1: v.Type = Value::AddressIndex; v.U = r.U8(); break;
				case DW_FORM_addrx2: v.Type = Value::AddressIndex; v.U = r.U16(); break;
				case DW_FORM_addrx3: v.Type = Value::AddressIndex; v.U = r.Unsigned(3); break;
				case DW_FORM_addrx4: v.Type = Value::AddressIndex; v.U = r.U32(); break;
				case DW_FORM_flag: v.Type = Value::Flag; v.U = r.U8(); break;
				case DW_FORM_flag_present: v.Type = Value::Flag; v.U = 1; break;
				// references in the unit are relative to its start
				case DW_FORM_ref1: v.Type = Value::Reference; v.U = u.Start + r.U8(); break;
				case DW_FORM_ref2: v.Type = Value::Reference; v.U = u.Start + r.U16(); break;
				case DW_FORM_ref4: v.Type = Value::Reference; v.U = u.Start + r.U32(); break;
				case DW_FORM_ref8: v.Type = Value::Reference; v.U = u.Start + r.U64(); break;
				case DW_FORM_ref_udata: v.Type = Value::Reference; v.U = u.Start + r.Uleb(); break;
				case DW_FORM_ref_addr: v.Type = Value::Reference; v.U = r.Unsigned(u.Version <= 2 ? u.AddressSize : u.OffsetSize); break;
				case DW_FORM_ref_sig8: r.Skip(8); break;
				case DW_FORM_ref_sup4: r.Skip(4); break;
				case DW_FORM_ref_sup8: r.Skip(8); break;
				case DW_FORM_GNU_ref_alt: r.Unsigned(u.OffsetSize); break;
				case DW_FORM_sec_offset: v.Type = Value::Constant; v.U = r.Unsigned(u.OffsetSize); break;
				case DW_FORM_loclistx: v.Type = Value::LocListIndex; v.U = r.Uleb(); break;
				case DW_FORM_rnglistx: r.Uleb(); break;
				case DW_FORM_indirect:
				{
					auto actual = (uint32_t)r.Uleb();
					if (actual == DW_FORM_indirect)
						return false;
					return ReadValue(r, u, actual, actual == DW_FORM_implicit_const ? r.Sleb() : 0, v);
				}
				default:
					return false;
			}
			return !r.Bad;
		}

		// a string or an address that is an index in .debug_str_offsets or .debug_addr
		std::string Text(Value const& v, Unit const& u) {
			if (v.Type == Value::String)
				return v.Text;
			if (v.Type == Value::StringIndex) {
				// GCC's split DWARF (DW_FORM_GNU_str_index) and DWARF 5 without a base start after the header
				uint64_t base = u.HasStrOffsetsBase ? u.StrOffsetsBase : (u.Version >= 5 ? 8 : 0);
				Reader r{ m_StrOffsets, m_Elf.BigEndian(), 0 };
				r.Pos = (size_t)std::min<uint64_t>(base + v.U * u.OffsetSize, m_StrOffsets.size());
				auto offset = r.Unsigned(u.OffsetSize);
				return r.Bad ? std::string() : StringAt(m_Str, offset);
			}
			return {};
		}

		uint64_t Address(Value const& v, Unit const& u) {
			if (v.Type == Value::Address || v.Type == Value::Constant)
				return v.U;
			if (v.Type == Value::AddressIndex) {
				uint64_t base = u.HasAddrBase ? u.AddrBase : (u.Version >= 5 ? 8 : 0);
				Reader r{ m_Addr, m_Elf.BigEndian(), 0 };
				r.Pos = (size_t)std::min<uint64_t>(base + v.U * u.AddressSize, m_Addr.size());
				return r.Unsigned(u.AddressSize);
			}
			return 0;
		}

		void ReadUnits() {
			Reader r{ m_DebugInfo, m_Elf.BigEndian() };
			while (r.Has(4) && m_Info.Units.size() < 1000000) {
				Unit u;
				u.Start = r.Pos;
				uint64_t length = r.U32();
				if (length == 0xFFFFFFFF) {
					length = r.U64();
					u.OffsetSize = 8;
				}
				else if (length >= 0xFFFFFFF0) {
					m_Info.Problems.push_back(std::format(L"The unit at 0x{:X} has a reserved length", u.Start));
					break;
				}
				if (!r.Has((size_t)std::min<uint64_t>(length, SIZE_MAX))) {
					m_Info.Problems.push_back(std::format(L"The unit at 0x{:X} does not fit in .debug_info", u.Start));
					break;
				}
				u.End = r.Pos + length;
				u.Version = r.U16();
				DwarfUnit unit{ .Offset = u.Start, .Version = u.Version, .UnitType = 1 };
				uint64_t abbrevOffset;
				if (u.Version >= 5) {
					unit.UnitType = r.U8();
					u.AddressSize = r.U8();
					abbrevOffset = r.Unsigned(u.OffsetSize);
					if (unit.UnitType == 4 || unit.UnitType == 5)		// skeleton, split compile: the DWO ID
						r.Skip(8);
					else if (unit.UnitType == 2 || unit.UnitType == 6)	// type units: the signature and the type
						r.Skip(8 + u.OffsetSize);
				}
				else {
					abbrevOffset = r.Unsigned(u.OffsetSize);
					u.AddressSize = r.U8();
				}
				unit.AddressSize = u.AddressSize;
				if (u.Version < 2 || u.Version > 5 || (u.AddressSize != 4 && u.AddressSize != 8)) {
					m_Info.Problems.push_back(std::format(L"The unit at 0x{:X} has DWARF version {} and addresses of {} bytes, which are not supported",
						u.Start, u.Version, u.AddressSize));
					r.Pos = (size_t)u.End;
					continue;
				}
				auto index = (uint32_t)m_Info.Units.size();
				m_Info.Units.push_back(unit);
				ReadEntries(r, u, Abbreviations(abbrevOffset), index);
				r.Pos = (size_t)u.End;
			}
		}

		struct PendingFunction {
			uint64_t Specification{}, Origin{};
		};

		// what an entry is in, for its children: the type they are members of, the function whose variables they are, the
		// scope that qualifies the names of the types in it
		struct Scope {
			uint32_t Tag{};
			uint64_t Offset{};
			int64_t Type{ -1 };			// an index in Types
			int64_t Function{ -1 };		// an index in Functions (of a function with code, not inlined in another)
			std::string Name;
		};

		// the references of a type to others, by the offsets of their entries (resolved to ids once all are read)
		struct PendingType {
			uint64_t Target{};
			std::vector<uint64_t> Members;		// the types of the fields, or of the parameters
			std::vector<uint64_t> Dimensions;	// the counts of an array's
		};

		struct PendingVariables {
			std::vector<uint64_t> Parameters, Locals;	// their types
			int64_t FrameBase{ -1 };	// the CFA minus the frame base (-1: the frame base is not one that is known)
		};

		struct Variable {
			std::string Name;
			uint64_t Type{};
			bool Artificial{};
		};

		void ReadEntries(Reader& r, Unit& u, AbbreviationTable const& table, uint32_t unitIndex) {
			bool first = true;
			std::vector<std::pair<uint32_t, Value>> values;
			std::vector<Scope> scopes;
			while (r.Pos < u.End && !r.Bad) {
				uint64_t offset = r.Pos;
				auto code = r.Uleb();
				if (code == 0) {
					// the end of the children of an entry
					if (!scopes.empty())
						scopes.pop_back();
					continue;
				}
				auto it = table.find(code);
				if (it == table.end()) {
					m_Info.Problems.push_back(std::format(L"The entry at 0x{:X} has abbreviation {}, which is not in its table", offset, code));
					return;
				}
				auto const& abbrev = it->second;
				values.clear();
				for (auto const& spec : abbrev.Attributes) {
					Value v;
					if (!ReadValue(r, u, spec.Form, spec.Implicit, v)) {
						m_Info.Problems.push_back(std::format(L"The entry at 0x{:X} has form 0x{:X}, which is not supported", offset, spec.Form));
						return;
					}
					if (v.Type != Value::None)
						values.emplace_back(spec.Name, std::move(v));
				}
				auto find = [&](uint32_t name) -> Value const* {
					for (auto const& [n, v] : values)
						if (n == name)
							return &v;
					return nullptr;
				};
				auto constant = [&](uint32_t name, uint64_t otherwise = 0) {
					auto v = find(name);
					return v && v->Type == Value::Constant ? v->U : otherwise;
				};
				auto flag = [&](uint32_t name) {
					auto v = find(name);
					return v && v->Type == Value::Flag && v->U != 0;
				};
				// the type an entry has (the offset of its entry), 0 for none: void
				auto typeRef = [&]() -> uint64_t {
					auto v = find(DW_AT_type);
					return v && v->Type == Value::Reference ? v->U : 0;
				};
				auto name = [&]() {
					auto v = find(DW_AT_name);
					return v ? Text(*v, u) : std::string();
				};
				Scope* parent = scopes.empty() ? nullptr : &scopes.back();
				Scope scope{ .Tag = abbrev.Tag, .Offset = offset, .Name = parent ? parent->Name : std::string() };

				if (first && (abbrev.Tag == DW_TAG_compile_unit || abbrev.Tag == DW_TAG_partial_unit || abbrev.Tag == DW_TAG_skeleton_unit)) {
					// the bases first: the other attributes of the unit may need them
					if (auto v = find(DW_AT_str_offsets_base))
						u.StrOffsetsBase = v->U, u.HasStrOffsetsBase = true;
					if (auto v = find(DW_AT_addr_base); v || (v = find(DW_AT_GNU_addr_base)))
						u.AddrBase = v->U, u.HasAddrBase = true;
				if (auto v = find(DW_AT_loclists_base))
					u.LoclistsBase = v->U, u.HasLoclistsBase = true;
					auto& unit = m_Info.Units[unitIndex];
					if (auto v = find(DW_AT_name))
						unit.Name = Text(*v, u);
					if (auto v = find(DW_AT_producer))
						unit.Producer = Text(*v, u);
					if (auto v = find(DW_AT_comp_dir))
						unit.CompDir = Text(*v, u);
					if (auto v = find(DW_AT_language))
						unit.Language = (uint32_t)v->U;
					if (auto low = find(DW_AT_low_pc)) {
						unit.LowPc = u.BaseAddress = Address(*low, u);
						if (auto high = find(DW_AT_high_pc)) {
							unit.HighPc = high->Type == Value::Constant ? unit.LowPc + high->U : Address(*high, u);
							unit.HasRange = true;
						}
					}
					scope.Name.clear();
				}
				first = false;

				// a new type: its index
				auto newType = [&](DwarfTypeKind kind) {
					auto index = m_Info.Types.size();
					auto& t = m_Info.Types.emplace_back();
					t.Kind = kind;
					t.Size = (uint32_t)constant(DW_AT_byte_size);
					m_Pending.push_back({ .Target = typeRef() });
					m_TypeAt[offset] = (uint32_t)index;
					scope.Type = (int64_t)index;
					return index;
				};
				auto qualified = [&](std::string const& n) {
					return n.empty() || scope.Name.empty() ? n : scope.Name + "::" + n;
				};
				auto parentType = [&](uint32_t tag) -> DwarfType* {
					if (!parent || parent->Type < 0 || parent->Tag != tag)
						return nullptr;
					return &m_Info.Types[(size_t)parent->Type];
				};
				// the variables of the function an entry is in (directly, or in its blocks)
				auto inFunction = [&]() -> int64_t {
					return parent && parent->Type < 0 ? parent->Function : -1;
				};

				switch (abbrev.Tag) {
					case DW_TAG_subprogram:
					{
						std::string linkage;
						auto n = name();
						if (auto v = find(DW_AT_linkage_name); v || (v = find(DW_AT_MIPS_linkage_name)))
							linkage = Text(*v, u);
						// the declarations that definitions refer to
						if (!n.empty() || !linkage.empty())
							m_Names[offset] = { n, linkage };
						PendingFunction pending;
						if (auto v = find(DW_AT_specification); v && v->Type == Value::Reference)
							pending.Specification = v->U;
						if (auto v = find(DW_AT_abstract_origin); v && v->Type == Value::Reference)
							pending.Origin = v->U;
						if (pending.Specification || pending.Origin)
							m_References[offset] = pending;
						if (auto type = typeRef())
							m_Returns[offset] = type;

						if (auto low = find(DW_AT_low_pc)) {
							DwarfFunction f{ .Name = n, .LinkageName = linkage, .LowPc = Address(*low, u), .Unit = unitIndex };
							f.HighPc = f.LowPc;
							if (auto high = find(DW_AT_high_pc))
								f.HighPc = high->Type == Value::Constant ? f.LowPc + high->U : Address(*high, u);
							f.External = flag(DW_AT_external);
							if (auto v = find(DW_AT_decl_line))
								f.Line = (uint32_t)v->U;
							scope.Function = (int64_t)m_Info.Functions.size();
							m_FunctionEntries.push_back({ m_Info.Functions.size(), offset });
							m_Info.Functions.push_back(std::move(f));
							auto& variables = m_Variables.emplace_back();
							if (auto v = find(DW_AT_frame_base); v && v->Type == Value::Block)
								variables.FrameBase = FrameBase(v->Text, u);
							m_Info.Units[unitIndex].Functions++;
						}
						break;
					}

					case DW_TAG_lexical_block:
						scope.Function = inFunction();
						break;

					case DW_TAG_formal_parameter:
					case DW_TAG_variable:
					{
						Variable var{ name(), typeRef(), flag(DW_AT_artificial) };
						// an instance of an inline function (or a concrete one of an abstract one) has the names and types of
						// its variables in the abstract one
						if (auto v = find(DW_AT_abstract_origin); v && v->Type == Value::Reference)
							if (auto origin = m_VariableAt.find(v->U); origin != m_VariableAt.end()) {
								if (var.Name.empty())
									var.Name = origin->second.Name;
								if (!var.Type)
									var.Type = origin->second.Type;
								var.Artificial |= origin->second.Artificial;
							}
						// a definition of a static member has its name and type in its declaration
						if (auto v = find(DW_AT_specification); v && v->Type == Value::Reference)
							if (auto declared = m_VariableAt.find(v->U); declared != m_VariableAt.end()) {
								if (var.Name.empty())
									var.Name = declared->second.Name;
								if (!var.Type)
									var.Type = declared->second.Type;
							}
						if (!var.Name.empty() || var.Type)
							m_VariableAt[offset] = var;
						// at an address (DW_OP_addr; DW_OP_addrx of DWARF 5): a global, or a static variable of a function
						if (auto v = find(DW_AT_location); v && v->Type == Value::Block && abbrev.Tag == DW_TAG_variable && !var.Name.empty()) {
							Reader e{ std::span((std::byte const*)v->Text.data(), v->Text.size()), m_Elf.BigEndian() };
							auto op = e.U8();
							uint64_t address = 0;
							if (op == 0x03)		// DW_OP_addr
								address = e.Unsigned(u.AddressSize);
							else if (op == 0xA1 || op == 0xFB) {	// DW_OP_addrx, DW_OP_GNU_addr_index
								Value index{ .Type = Value::AddressIndex, .U = e.Uleb() };
								address = Address(index, u);
							}
							if (address && !e.Bad && e.Pos == e.Data.size()) {
								auto n = inFunction() >= 0 ? var.Name : qualified(var.Name);
								m_Globals.push_back(var.Type);
								m_Info.Globals.push_back({ n, address });
								break;
							}
						}
						if (auto function = parentType(DW_TAG_subroutine_type); function && abbrev.Tag == DW_TAG_formal_parameter) {
							function->Parameters.push_back(0);
							m_Pending[(size_t)parent->Type].Members.push_back(var.Type);
							break;
						}
						auto f = inFunction();
						if (f < 0 || (abbrev.Tag == DW_TAG_formal_parameter && parent->Tag != DW_TAG_subprogram))
							break;
						DwarfVariable dv{ .Name = var.Name, .Artificial = var.Artificial };
						auto& pending = m_Variables[(size_t)f];
						auto& function = m_Info.Functions[(size_t)f];
						if (auto v = find(DW_AT_location)) {
							if (v->Type == Value::Block) {
								// in one place: on the stack, or in a register throughout the function
								auto place = PlaceOf(v->Text, pending.FrameBase);
								if (place.Stack) {
									dv.OnStack = true;
									dv.CfaOffset = place.Offset;
								}
								else if (place.Register >= 0)
									dv.InRegisters.push_back({ function.LowPc, function.HighPc, (uint16_t)place.Register });
							}
							else if (v->Type == Value::LocListIndex || (v->Type == Value::Constant &&
								(v->Form == DW_FORM_sec_offset || v->Form == DW_FORM_data4 || v->Form == DW_FORM_data8))) {
								// in places that change (optimized code): those in registers, and the place on the stack if it
								// has one (the same one each time it is there)
								int64_t stack = 0;
								int stackPlaces = 0;
								bool sameStack = true;
								LocationList(*v, u, [&](uint64_t begin, uint64_t end, std::string_view expression) {
									auto place = PlaceOf(expression, pending.FrameBase);
									if (place.Register >= 0 && begin < end)
										dv.InRegisters.push_back({ begin, end, (uint16_t)place.Register });
									else if (place.Stack) {
										sameStack &= !stackPlaces++ || place.Offset == stack;
										stack = place.Offset;
									}
									});
								if (stackPlaces && sameStack) {
									dv.OnStack = true;
									dv.CfaOffset = stack;
								}
							}
						}
						if (abbrev.Tag == DW_TAG_formal_parameter) {
							function.Parameters.push_back(std::move(dv));
							pending.Parameters.push_back(var.Type);
						}
						else if (!find(DW_AT_const_value)) {
							function.Locals.push_back(std::move(dv));
							pending.Locals.push_back(var.Type);
						}
						break;
					}

					case DW_TAG_unspecified_parameters:
						if (auto function = parentType(DW_TAG_subroutine_type))
							function->Variadic = true;
						else if (parent && parent->Tag == DW_TAG_subprogram)
							m_Variadic.insert(parent->Offset);
						break;

					case DW_TAG_base_type:
					{
						auto& t = m_Info.Types[newType(DwarfTypeKind::Integer)];
						t.Name = name();
						switch (constant(DW_AT_encoding)) {
							case DW_ATE_boolean: t.Kind = DwarfTypeKind::Boolean; break;
							case DW_ATE_float: t.Kind = DwarfTypeKind::Float; break;
							case DW_ATE_signed: t.Kind = t.Name == "wchar_t" ? DwarfTypeKind::Char : DwarfTypeKind::Integer; break;
							case DW_ATE_unsigned: t.Signed = false; break;
							case DW_ATE_signed_char: t.Kind = DwarfTypeKind::Char; break;
							case DW_ATE_unsigned_char: case DW_ATE_UTF: t.Kind = DwarfTypeKind::Char; t.Signed = false; break;
							default: t.Kind = DwarfTypeKind::Unknown; break;	// complex, decimal...
						}
						break;
					}

					case DW_TAG_pointer_type:
					case DW_TAG_reference_type:
					case DW_TAG_rvalue_reference_type:
					{
						auto& t = m_Info.Types[newType(DwarfTypeKind::Pointer)];
						if (!t.Size)
							t.Size = u.AddressSize;
						break;
					}

					case DW_TAG_ptr_to_member_type:
					{
						auto& t = m_Info.Types[newType(DwarfTypeKind::Unknown)];
						if (!t.Size)
							t.Size = u.AddressSize;
						break;
					}

					case DW_TAG_const_type:
					case DW_TAG_volatile_type:
					case DW_TAG_restrict_type:
					case DW_TAG_atomic_type:
					case DW_TAG_immutable_type:
						m_Qualifiers[offset] = typeRef();
						break;

					case DW_TAG_unspecified_type:
					{
						// decltype(nullptr) is a pointer
						auto n = name();
						auto& t = m_Info.Types[newType(n.find("nullptr") != std::string::npos ? DwarfTypeKind::Pointer : DwarfTypeKind::Void)];
						t.Name = n;
						if (t.Kind == DwarfTypeKind::Pointer && !t.Size)
							t.Size = u.AddressSize;
						break;
					}

					case DW_TAG_typedef:
						// one of a class (std::vector<int>::size_type) is the type it names: its name is long, and says less
						if (parent && (parent->Tag == DW_TAG_structure_type || parent->Tag == DW_TAG_class_type || parent->Tag == DW_TAG_union_type))
							m_Qualifiers[offset] = typeRef();
						else
							m_Info.Types[newType(DwarfTypeKind::Typedef)].Name = qualified(name());
						break;

					case DW_TAG_structure_type:
					case DW_TAG_class_type:
					case DW_TAG_union_type:
					case DW_TAG_enumeration_type:
					{
						auto kind = abbrev.Tag == DW_TAG_union_type ? DwarfTypeKind::Union :
							abbrev.Tag == DW_TAG_enumeration_type ? DwarfTypeKind::Enum : DwarfTypeKind::Struct;
						auto& t = m_Info.Types[newType(kind)];
						auto n = name();
						t.Name = qualified(n);
						t.Declaration = flag(DW_AT_declaration);
						if (!n.empty())
							scope.Name = t.Name;
						break;
					}

					case DW_TAG_member:
					case DW_TAG_inheritance:
					{
						auto type = parentType(DW_TAG_structure_type);
						if (!type && !(type = parentType(DW_TAG_class_type)))
							type = parentType(DW_TAG_union_type);
						// (a static member is declared in the type, not in it)
						if (!type || flag(DW_AT_declaration) || flag(DW_AT_external))
							break;
						DwarfType::Field field{ .Name = abbrev.Tag == DW_TAG_inheritance ? std::string() : name() };
						uint64_t bit = 0;
						if (auto v = find(DW_AT_data_member_location)) {
							if (v->Type == Value::Constant)
								bit = v->U * 8;
							else if (v->Type == Value::Block) {
								// DW_OP_plus_uconst N (of DWARF 2)
								Reader e{ std::span((std::byte const*)v->Text.data(), v->Text.size()) };
								if (e.U8() != DW_OP_plus_uconst)
									break;
								bit = e.Uleb() * 8;
							}
							else
								break;
						}
						if (auto bits = constant(DW_AT_bit_size)) {
							field.Bits = (uint32_t)bits;
							if (auto v = find(DW_AT_data_bit_offset); v && v->Type == Value::Constant)
								bit = v->U;		// from the start of the type (DWARF 4)
							else if (auto old = find(DW_AT_bit_offset); old && old->Type == Value::Constant) {
								// of DWARF 2 and 3: from the most significant bit of the storage (of its byte size) at the
								// location (little endian: the bits are from the least significant then)
								auto storage = constant(DW_AT_byte_size, 4) * 8;
								bit += storage - old->U - bits;
							}
						}
						field.Offset = (uint32_t)(bit / 8);
						field.BitPosition = field.Bits ? (uint32_t)(bit % 8) : 0;
						type->Fields.push_back(std::move(field));
						m_Pending[(size_t)parent->Type].Members.push_back(typeRef());
						break;
					}

					case DW_TAG_enumerator:
						if (auto type = parentType(DW_TAG_enumeration_type))
							if (auto v = find(DW_AT_const_value); v && v->Type == Value::Constant)
								type->Values.emplace_back(name(), v->U);
						break;

					case DW_TAG_array_type:
						newType(DwarfTypeKind::Array);
						break;

					case DW_TAG_subrange_type:
						if (parentType(DW_TAG_array_type)) {
							// the count, or the upper bound (C's lower bound is 0); 0 if it has neither (int a[])
							uint64_t count = constant(DW_AT_count);
							if (auto v = find(DW_AT_upper_bound); !count && v && v->Type == Value::Constant)
								count = v->U + 1 - constant(0x22 /* DW_AT_lower_bound */);
							m_Pending[(size_t)parent->Type].Dimensions.push_back(count);
						}
						break;

					case DW_TAG_subroutine_type:
						newType(DwarfTypeKind::Function);
						break;

					case DW_TAG_namespace:
					{
						auto n = name();
						scope.Name = qualified(n.empty() ? std::string("(anonymous namespace)") : n);
						break;
					}

					case DW_TAG_inlined_subroutine:
						// its variables are of the inline function
						break;
				}
				if (abbrev.Children)
					scopes.push_back(std::move(scope));
			}
		}

		// the CFA minus the frame base of a function: the CFA itself (of GCC); RBP or EBP (of x86 and x64 code with a frame
		// pointer: below the return address and the old frame pointer); -1 if it is another
		int64_t FrameBase(std::string const& expression, Unit const& u) const {
			if (expression.size() != 1)
				return -1;
			auto op = (uint8_t)expression[0];
			if (op == DW_OP_call_frame_cfa)
				return 0;
			auto machine = m_Elf.Machine();
			if ((machine == 62 && op == 0x56) || (machine == 3 && op == 0x55))	// DW_OP_reg6 (RBP), DW_OP_reg5 (EBP)
				return 2 * u.AddressSize;
			return -1;
		}

		// the id of the type of an entry: the type it is, or what a const, volatile... type is of; a declaration is the
		// definition of its name, if there is one. 0 (void) if there is none.
		uint32_t TypeId(uint64_t offset) const {
			for (int hop = 0; hop < 16 && offset; hop++) {
				if (auto q = m_Qualifiers.find(offset); q != m_Qualifiers.end()) {
					offset = q->second;
					continue;
				}
				auto t = m_TypeAt.find(offset);
				if (t == m_TypeAt.end())
					return 0;
				auto index = t->second;
				if (index < m_Definition.size() && m_Definition[index])
					return m_Definition[index];
				return index + 1;
			}
			return 0;
		}

		void ResolveTypes() {
			// the declarations of structs, unions and enums: their definitions (by name)
			auto count = m_Info.Types.size();
			m_Definition.assign(count, 0);
			std::unordered_map<std::string, uint32_t> definitions;
			auto key = [](DwarfType const& t) { return std::to_string((int)t.Kind) + ' ' + t.Name; };
			for (size_t i = 0; i < count; i++) {
				auto const& t = m_Info.Types[i];
				if (!t.Declaration && !t.Name.empty() && (t.Kind == DwarfTypeKind::Struct || t.Kind == DwarfTypeKind::Union || t.Kind == DwarfTypeKind::Enum))
					definitions.try_emplace(key(t), (uint32_t)i + 1);
			}
			for (size_t i = 0; i < count; i++)
				if (auto const& t = m_Info.Types[i]; t.Declaration && !t.Name.empty())
					if (auto d = definitions.find(key(t)); d != definitions.end())
						m_Definition[i] = d->second;

			for (size_t i = 0; i < count; i++) {
				auto& pending = m_Pending[i];
				auto target = TypeId(pending.Target);
				auto& t = m_Info.Types[i];
				for (size_t m = 0; m < pending.Members.size(); m++) {
					auto id = TypeId(pending.Members[m]);
					if (t.Kind == DwarfTypeKind::Function && m < t.Parameters.size())
						t.Parameters[m] = id;
					else if (m < t.Fields.size())
						t.Fields[m].Type = id;
				}
				if (t.Kind == DwarfTypeKind::Array && !pending.Dimensions.empty()) {
					// int a[2][3]: an array of 2 arrays of 3
					for (size_t d = pending.Dimensions.size(); d-- > 1; ) {
						DwarfType inner{ .Kind = DwarfTypeKind::Array, .Target = target, .Count = (uint32_t)pending.Dimensions[d] };
						m_Info.Types.push_back(std::move(inner));
						target = (uint32_t)m_Info.Types.size();
					}
					m_Info.Types[i].Count = (uint32_t)pending.Dimensions[0];
				}
				auto& type = m_Info.Types[i];
				type.Target = target;
				// (a base class has the name of its type)
				for (auto& f : type.Fields)
					if (f.Name.empty())
						if (auto base = m_Info.TypeOf(f.Type); base && base->Kind == DwarfTypeKind::Struct)
							f.Name = base->Name.substr(base->Name.rfind(':') == std::string::npos ? 0 : base->Name.rfind(':') + 1);
				if (type.Kind == DwarfTypeKind::Enum) {
					// signed if what it is of is (or, if that is not known, if a value is negative)
					auto of = m_Info.TypeOf(target);
					for (int hop = 0; hop < 8 && of && of->Kind == DwarfTypeKind::Typedef; hop++)
						of = m_Info.TypeOf(of->Target);
					type.Signed = of ? of->Signed : std::ranges::any_of(type.Values, [&](auto& v) {
						return type.Size && type.Size < 8 ? (v.second >> (type.Size * 8 - 1)) & 1 : (int64_t)v.second < 0;
						});
				}
			}

			for (size_t g = 0; g < m_Globals.size(); g++)
				m_Info.Globals[g].Type = TypeId(m_Globals[g]);

			// the prototypes of the functions: what they return (their declaration's, if it is there), their parameters
			for (auto [index, offset] : m_FunctionEntries) {
				auto& f = m_Info.Functions[index];
				auto& pending = m_Variables[index];
				DwarfType prototype{ .Kind = DwarfTypeKind::Function };
				for (int hop = 0; hop < 4; hop++) {
					if (auto r = m_Returns.find(offset); r != m_Returns.end() && !prototype.Target)
						prototype.Target = TypeId(r->second);
					prototype.Variadic |= m_Variadic.contains(offset);
					auto ref = m_References.find(offset);
					if (ref == m_References.end())
						break;
					offset = ref->second.Specification ? ref->second.Specification : ref->second.Origin;
				}
				for (size_t p = 0; p < f.Parameters.size(); p++) {
					f.Parameters[p].Type = TypeId(pending.Parameters[p]);
					prototype.Parameters.push_back(f.Parameters[p].Type);
				}
				for (size_t l = 0; l < f.Locals.size(); l++)
					f.Locals[l].Type = TypeId(pending.Locals[l]);
				m_Info.Types.push_back(std::move(prototype));
				f.Type = (uint32_t)m_Info.Types.size();
			}
		}
		// a definition without a name has it in its declaration (DW_AT_specification), or in the inline function it is
		// an instance of (DW_AT_abstract_origin), which may have it in its declaration in turn
		void ResolveNames() {
			for (auto [index, offset] : m_FunctionEntries) {
				auto& f = m_Info.Functions[index];
				auto at = offset;
				for (int hop = 0; hop < 4 && (f.Name.empty() || f.LinkageName.empty()); hop++) {
					auto ref = m_References.find(at);
					if (ref == m_References.end())
						break;
					at = ref->second.Specification ? ref->second.Specification : ref->second.Origin;
					if (auto names = m_Names.find(at); names != m_Names.end()) {
						if (f.Name.empty())
							f.Name = names->second.first;
						if (f.LinkageName.empty())
							f.LinkageName = names->second.second;
					}
				}
			}
		}

		ElfFile const& m_Elf;
		DwarfInfo& m_Info;
		std::vector<std::byte> m_DebugInfo, m_Abbrev, m_Str, m_LineStr, m_StrOffsets, m_Addr, m_Loc, m_Loclists;
		std::map<uint64_t, AbbreviationTable> m_Tables;
		std::unordered_map<uint64_t, std::pair<std::string, std::string>> m_Names;
		std::unordered_map<uint64_t, PendingFunction> m_References;
		std::vector<std::pair<size_t, uint64_t>> m_FunctionEntries;	// a function, and the offset of its entry
		std::vector<PendingType> m_Pending;							// of each type (by index)
		std::unordered_map<uint64_t, uint32_t> m_TypeAt;			// the entry of a type: its index
		std::unordered_map<uint64_t, uint64_t> m_Qualifiers;		// a const, volatile... type: the entry of its type
		std::vector<uint32_t> m_Definition;							// of a declaration (by index): the id of its definition
		std::vector<PendingVariables> m_Variables;					// of each function
		std::unordered_map<uint64_t, Variable> m_VariableAt;		// the variables and parameters by their entries
		std::unordered_map<uint64_t, uint64_t> m_Returns;			// of a function's entry: the entry of what it returns
		std::unordered_set<uint64_t> m_Variadic;					// the entries of functions with "..."
		std::vector<uint64_t> m_Globals;							// the types of the globals
	};
}

DwarfInfo ReadDwarf(ElfFile const& elf) {
	DwarfInfo info;
	DwarfReader(elf, info).Read();
	return info;
}

ElfDebugLink ReadDebugLink(ElfFile const& elf) {
	ElfDebugLink link;
	auto const& sections = elf.Sections();
	for (size_t i = 0; i < sections.size(); i++) {
		if (sections[i].Name != ".gnu_debuglink")
			continue;
		Reader r{ elf.SectionData(i), elf.BigEndian() };
		link.File = r.String();
		r.Pos = (r.Pos + 3) & ~(size_t)3;
		link.Crc = r.U32();
		link.Present = !r.Bad && !link.File.empty();
		break;
	}
	return link;
}

std::vector<std::wstring> DebugFileCandidates(std::wstring const& path, ElfDebugLink const& link, std::string const& buildId) {
	std::vector<std::wstring> candidates;
	auto slash = path.find_last_of(L"\\/");
	auto dir = slash == std::wstring::npos ? std::wstring() : path.substr(0, slash + 1);
	auto self = slash == std::wstring::npos ? path : path.substr(slash + 1);
	auto name = Widen(link.File);
	if (link.Present) {
		if (name != self)
			candidates.push_back(dir + name);
		candidates.push_back(dir + L".debug\\" + name);
	}
	// a file of a WSL distribution: \\wsl.localhost\<distro>\ or \\wsl$\<distro>\ is the root of its file system
	std::wstring root;
	for (auto prefix : { L"\\\\wsl.localhost\\", L"\\\\wsl$\\" }) {
		if (_wcsnicmp(path.c_str(), prefix, wcslen(prefix)) == 0) {
			auto end = path.find(L'\\', wcslen(prefix));
			if (end != std::wstring::npos)
				root = path.substr(0, end + 1);
		}
	}
	if (!root.empty()) {
		if (buildId.size() > 2)
			candidates.push_back(root + L"usr\\lib\\debug\\.build-id\\" + Widen(buildId.substr(0, 2)) + L"\\" + Widen(buildId.substr(2)) + L".debug");
		if (link.Present && dir.size() >= root.size())
			candidates.push_back(root + L"usr\\lib\\debug\\" + dir.substr(root.size()) + name);
	}
	return candidates;
}

uint32_t Crc32(std::span<const std::byte> data) {
	uLong crc = crc32(0, nullptr, 0);
	// crc32 takes 32-bit lengths
	while (!data.empty()) {
		auto n = (uInt)std::min<size_t>(data.size(), 1u << 30);
		crc = crc32(crc, (Bytef const*)data.data(), n);
		data = data.subspan(n);
	}
	return (uint32_t)crc;
}

ElfDebugInfo LoadElfDebugInfo(ElfFile const& elf) {
	ElfDebugInfo info;
	info.Link = ReadDebugLink(elf);
	info.Dwarf = ReadDwarf(elf);
	if (!info.Dwarf.Empty())
		return info;
	auto buildId = elf.BuildId();
	if (!info.Link.Present && buildId.empty())
		return info;
	for (auto const& candidate : DebugFileCandidates(elf.Path(), info.Link, buildId)) {
		std::error_code ec;
		if (!std::filesystem::is_regular_file(candidate, ec)) {
			info.Searched.push_back(candidate);
			continue;
		}
		ElfFile file;
		if (!file.Open(candidate))
			continue;
		// it has to be the debug file of this file: the CRC of the link, or the same build ID
		bool matches = info.Link.Present ? Crc32(file.Data()) == info.Link.Crc : file.BuildId() == buildId;
		if (!matches && !buildId.empty())
			matches = file.BuildId() == buildId;
		if (!matches) {
			info.Searched.push_back(candidate + L" (does not match)");
			continue;
		}
		info.Dwarf = ReadDwarf(file);
		info.DebugFile = candidate;
		info.Searched.clear();
		break;
	}
	return info;
}

std::wstring DwarfInfo::LanguageName(uint32_t language) {
	switch (language) {
		case 0x01: return L"C89";
		case 0x02: return L"C";
		case 0x03: return L"Ada 83";
		case 0x04: return L"C++";
		case 0x05: return L"COBOL 74";
		case 0x06: return L"COBOL 85";
		case 0x07: return L"Fortran 77";
		case 0x08: return L"Fortran 90";
		case 0x09: return L"Pascal 83";
		case 0x0A: return L"Modula-2";
		case 0x0B: return L"Java";
		case 0x0C: return L"C99";
		case 0x0D: return L"Ada 95";
		case 0x0E: return L"Fortran 95";
		case 0x0F: return L"PL/I";
		case 0x10: return L"Objective-C";
		case 0x11: return L"Objective-C++";
		case 0x12: return L"UPC";
		case 0x13: return L"D";
		case 0x14: return L"Python";
		case 0x15: return L"OpenCL";
		case 0x16: return L"Go";
		case 0x17: return L"Modula-3";
		case 0x18: return L"Haskell";
		case 0x19: return L"C++03";
		case 0x1A: return L"C++11";
		case 0x1B: return L"OCaml";
		case 0x1C: return L"Rust";
		case 0x1D: return L"C11";
		case 0x1E: return L"Swift";
		case 0x1F: return L"Julia";
		case 0x20: return L"Dylan";
		case 0x21: return L"C++14";
		case 0x22: return L"Fortran 03";
		case 0x23: return L"Fortran 08";
		case 0x24: return L"RenderScript";
		case 0x25: return L"BLISS";
		case 0x26: return L"Kotlin";
		case 0x27: return L"Zig";
		case 0x28: return L"Crystal";
		case 0x2A: return L"C++17";
		case 0x2B: return L"C++20";
		case 0x2C: return L"C17";
		case 0x2D: return L"Fortran 18";
		case 0x2E: return L"Ada 2005";
		case 0x2F: return L"Ada 2012";
		case 0x8001: return L"MIPS Assembler";
		case 0x8E57: return L"GOOGLE RenderScript";
		case 0xB000: return L"Borland Delphi";
	}
	return language ? std::format(L"0x{:X}", language) : L"";
}

std::wstring DwarfInfo::UnitTypeName(uint8_t type) {
	switch (type) {
		case 1: return L"Compile";
		case 2: return L"Type";
		case 3: return L"Partial";
		case 4: return L"Skeleton";
		case 5: return L"Split Compile";
		case 6: return L"Split Type";
	}
	return std::to_wstring(type);
}

DwarfFunction const* DwarfInfo::FunctionAt(uint64_t address) const {
	auto it = std::ranges::lower_bound(Functions, address, {}, &DwarfFunction::LowPc);
	return it != Functions.end() && it->LowPc == address ? &*it : nullptr;
}

uint32_t DwarfInfo::TypeByName(std::string const& name) const {
	uint32_t declared = 0;
	for (size_t i = 0; i < Types.size(); i++) {
		auto const& t = Types[i];
		if (t.Name != name || (t.Kind != DwarfTypeKind::Struct && t.Kind != DwarfTypeKind::Union && t.Kind != DwarfTypeKind::Enum && t.Kind != DwarfTypeKind::Typedef))
			continue;
		if (!t.Declaration)
			return (uint32_t)i + 1;
		if (!declared)
			declared = (uint32_t)i + 1;
	}
	return declared;
}
