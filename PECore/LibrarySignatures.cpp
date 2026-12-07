#include "pch.h"
#include "LibrarySignatures.h"
#include "CoffObject.h"
#include "LibArchive.h"
#include <algorithm>
#include <fstream>
#include <map>
#include <set>
#include <sstream>
#include <compressapi.h>
#include <lzma.h>

#pragma comment(lib, "cabinet.lib")

namespace {
	// How many bytes a relocation writes (0: none, IMAGE_REL_*_ABSOLUTE); ARM64's are of the instruction they are in
	uint8_t RelocationSize(uint16_t machine, uint16_t type) {
		switch (machine) {
			case IMAGE_FILE_MACHINE_AMD64:
				switch (type) {
					case IMAGE_REL_AMD64_ABSOLUTE: return 0;
					case IMAGE_REL_AMD64_ADDR64: return 8;
					case IMAGE_REL_AMD64_SECTION: return 2;
					case IMAGE_REL_AMD64_SECREL7: return 1;
					default: return 4;
				}
			case IMAGE_FILE_MACHINE_I386:
				switch (type) {
					case IMAGE_REL_I386_ABSOLUTE: return 0;
					case IMAGE_REL_I386_DIR16: case IMAGE_REL_I386_REL16: case IMAGE_REL_I386_SECTION: return 2;
					case IMAGE_REL_I386_SECREL7: return 1;
					default: return 4;
				}
			case IMAGE_FILE_MACHINE_ARM64:
				switch (type) {
					case IMAGE_REL_ARM64_ABSOLUTE: return 0;
					case IMAGE_REL_ARM64_ADDR64: return 8;
					case IMAGE_REL_ARM64_SECTION: return 2;
					default: return 4;
				}
		}
		return 4;
	}

	// a relocation of a call or a jump to the function it names: x86 and x64 a rel32 after E8 or E9, ARM64 a b or a bl
	bool IsCall(uint16_t machine, uint16_t type, std::span<const std::byte> code, uint32_t offset) {
		switch (machine) {
			case IMAGE_FILE_MACHINE_AMD64:
				return type == IMAGE_REL_AMD64_REL32 && offset > 0 && ((uint8_t)code[offset - 1] == 0xE8 || (uint8_t)code[offset - 1] == 0xE9);
			case IMAGE_FILE_MACHINE_I386:
				return type == IMAGE_REL_I386_REL32 && offset > 0 && ((uint8_t)code[offset - 1] == 0xE8 || (uint8_t)code[offset - 1] == 0xE9);
			case IMAGE_FILE_MACHINE_ARM64:
				return type == IMAGE_REL_ARM64_BRANCH26;
		}
		return false;
	}

	uint64_t Fnv(uint64_t hash, uint8_t byte) {
		return (hash ^ byte) * 0x100000001B3ULL;
	}

	// the key of the index: the machine, the number of bytes, the bytes
	uint64_t Key(uint16_t machine, std::span<const uint8_t> bytes) {
		uint64_t hash = 0xCBF29CE484222325ULL;
		hash = Fnv(Fnv(hash, (uint8_t)machine), (uint8_t)(machine >> 8));
		hash = Fnv(hash, (uint8_t)bytes.size());
		for (auto b : bytes)
			hash = Fnv(hash, b);
		return hash;
	}

	// the fixed bytes a signature starts with (at most 16)
	size_t Prefix(LibrarySignatures::Signature const& s) {
		size_t prefix = std::min<size_t>(16, s.Code.size());
		if (!s.Masked.empty())
			prefix = std::min<size_t>(prefix, s.Masked.front().first);
		return prefix;
	}

	bool Fixed(LibrarySignatures::Signature const& s) {
		size_t masked = 0;
		for (auto const& [offset, count] : s.Masked)
			masked += count;
		return s.Code.size() >= LibrarySignatures::MinLength && s.Code.size() - masked >= LibrarySignatures::MinFixed;
	}

	void PutVarint(std::string& out, uint64_t value) {
		do {
			uint8_t b = value & 0x7F;
			value >>= 7;
			out += (char)(value ? b | 0x80 : b);
		} while (value);
	}

	// Reads the parts of a file of signatures (TPESIG2) in turn; past their end (or a varint too long), not ok
	struct Reader {
		std::string_view data;
		bool ok = true;

		uint64_t Varint() {
			uint64_t value = 0;
			for (int shift = 0; ok; shift += 7) {
				if (data.empty() || shift > 63) {
					ok = false;
					break;
				}
				uint8_t b = (uint8_t)data[0];
				data.remove_prefix(1);
				value |= uint64_t(b & 0x7F) << shift;
				if (!(b & 0x80))
					return value;
			}
			return 0;
		}
		template<typename T>
		T Get() {
			T value{};
			if (!ok || data.size() < sizeof(T))
				ok = false;
			else {
				memcpy(&value, data.data(), sizeof(T));
				data.remove_prefix(sizeof(T));
			}
			return value;
		}
		std::string_view Bytes(size_t size) {
			if (!ok || data.size() < size) {
				ok = false;
				return {};
			}
			auto bytes = data.substr(0, size);
			data.remove_prefix(size);
			return bytes;
		}
	};
}

size_t LibrarySignatures::AddObject(CoffObject const& object) {
	auto machine = object.Machine();
	if (machine != IMAGE_FILE_MACHINE_AMD64 && machine != IMAGE_FILE_MACHINE_I386 && machine != IMAGE_FILE_MACHINE_ARM64)
		return 0;
	auto const& sections = object.Sections();
	auto const& symbols = object.Symbols();
	size_t added = 0;
	for (size_t s = 0; s < sections.size(); s++) {
		auto const& section = sections[s];
		if (!(section.Characteristics & IMAGE_SCN_CNT_CODE))
			continue;
		auto data = object.SectionData(s);
		if (data.empty())
			continue;
		// the functions of the section, in order
		std::vector<CoffSymbol const*> functions;
		for (auto const& sym : symbols)
			if (sym.SectionNumber == (int32_t)s + 1 && (sym.Type >> 4) == IMAGE_SYM_DTYPE_FUNCTION &&
				(sym.StorageClass == IMAGE_SYM_CLASS_EXTERNAL || sym.StorageClass == IMAGE_SYM_CLASS_STATIC) &&
				!sym.Name.empty() && sym.Name[0] != '$' && sym.Name[0] != '.' && sym.Value < data.size())
				functions.push_back(&sym);
		std::stable_sort(functions.begin(), functions.end(), [](auto a, auto b) { return a->Value < b->Value; });
		// the relocations of the section
		std::vector<CoffRelocation const*> relocations;
		for (auto const& r : object.Relocations())
			if (r.Section == s)
				relocations.push_back(&r);
		std::sort(relocations.begin(), relocations.end(), [](auto a, auto b) { return a->Offset < b->Offset; });
		for (size_t f = 0; f < functions.size(); f++) {
			uint32_t begin = functions[f]->Value;
			uint32_t end = f + 1 < functions.size() ? functions[f + 1]->Value : (uint32_t)data.size();
			if (end <= begin)
				continue;
			Signature signature;
			signature.Machine = machine;
			signature.Name = functions[f]->Name;
			signature.Code.assign((uint8_t const*)data.data() + begin, (uint8_t const*)data.data() + end);
			for (auto r : relocations) {
				if (r->Offset < begin || r->Offset >= end)
					continue;
				auto size = RelocationSize(machine, r->Type);
				if (size == 0)
					continue;
				auto offset = r->Offset - begin;
				if (machine == IMAGE_FILE_MACHINE_ARM64 && size == 4)
					offset &= ~3u;
				size = (uint8_t)std::min<uint32_t>(size, end - begin - offset);
				signature.Masked.emplace_back(offset, size);
				if (IsCall(machine, r->Type, data, r->Offset))
					if (auto target = object.SymbolByIndex(r->SymbolIndex); target && !target->Name.empty() && target->Name[0] != '$')
						signature.Calls.emplace_back(offset, target->Name);
			}
			if (!Fixed(signature))
				continue;
			m_Signatures.push_back(std::move(signature));
			added++;
		}
	}
	m_Indexed = false;
	return added;
}

size_t LibrarySignatures::AddLibrary(LibArchive const& library) {
	size_t added = 0;
	for (size_t i = 0; i < library.Members().size(); i++) {
		if (library.Members()[i].Kind != ArchiveMemberKind::Object)
			continue;
		CoffObject object;
		if (object.Parse(library.MemberData(i)))
			added += AddObject(object);
	}
	return added;
}

void LibrarySignatures::Finish() {
	// by code (the bytes the linker writes are 0: they are not compared, and so the files compress better): one of each name;
	// of several names, ambiguous
	std::map<std::string, size_t> byCode;
	std::vector<Signature> kept;
	for (auto& s : m_Signatures) {
		for (auto const& [offset, count] : s.Masked)
			std::fill_n(s.Code.begin() + offset, count, 0);
		std::string key((char const*)&s.Machine, 2);
		key.append((char const*)s.Code.data(), s.Code.size());
		for (auto const& [offset, count] : s.Masked)
			key += std::to_string(offset) + ":" + std::to_string(count) + ";";
		auto [it, added] = byCode.try_emplace(key, kept.size());
		if (added)
			kept.push_back(std::move(s));
		else if (kept[it->second].Name != s.Name)
			kept[it->second].Ambiguous = true;
	}
	m_Signatures = std::move(kept);
	m_Indexed = false;
}

// A file: "TPESIG2\0", the size of the data, then the data compressed (an xz stream, LZMA2). The data is in columns, which
// compress better than the signatures one after the other (the numbers are varints):
//   the count of names, the names (each ends with 0): those of the functions and of what they call
//   the count of signatures; each: the machine (2 bytes), ambiguous (1), its name, the sizes of its code, masked and calls
//   the masked bytes of each: the offset (from the one before), the count (1)
//   the calls of each: the offset (from the one before), the name
//   the code of each (the bytes the linker writes are 0)
// (TPESIG1, read too: the data compressed with LZMS, each signature after the other, of fixed-size numbers)
bool LibrarySignatures::Save(std::wstring const& path) const {
	std::unordered_map<std::string_view, uint32_t> ids;
	std::string names, header, masked, calls, code;
	uint32_t count = 0;
	auto name = [&](std::string const& text) {
		auto [it, added] = ids.try_emplace(text, count);
		if (added) {
			names.append(text.data(), text.size());
			names += '\0';
			count++;
		}
		return it->second;
	};
	for (auto const& s : m_Signatures) {
		header.append((char const*)&s.Machine, sizeof(s.Machine));
		header += (char)s.Ambiguous;
		PutVarint(header, name(s.Name));
		PutVarint(header, s.Code.size());
		PutVarint(header, s.Masked.size());
		PutVarint(header, s.Calls.size());
		uint32_t at = 0;
		for (auto const& [offset, n] : s.Masked) {
			PutVarint(masked, offset - at);
			masked += (char)n;
			at = offset;
		}
		at = 0;
		for (auto const& [offset, target] : s.Calls) {
			PutVarint(calls, offset - at);
			PutVarint(calls, name(target));
			at = offset;
		}
		auto start = code.size();
		code.append((char const*)s.Code.data(), s.Code.size());
		for (auto const& [offset, n] : s.Masked)
			std::fill_n(code.begin() + start + offset, n, '\0');
	}
	std::string data;
	PutVarint(data, count);
	data += names;
	PutVarint(data, m_Signatures.size());
	data += header;
	data += masked;
	data += calls;
	data += code;

	// LZMA2 of the best preset, of a dictionary no larger than the data (the memory to compress is about 10 times it)
	lzma_options_lzma options;
	if (lzma_lzma_preset(&options, 9 | LZMA_PRESET_EXTREME))
		return false;
	uint32_t dictionary = LZMA_DICT_SIZE_MIN;
	while (dictionary < data.size() && dictionary < options.dict_size)
		dictionary *= 2;
	options.dict_size = dictionary;
	lzma_filter filters[] = { { LZMA_FILTER_LZMA2, &options }, { LZMA_VLI_UNKNOWN, nullptr } };
	std::string compressed(lzma_stream_buffer_bound(data.size()), '\0');
	size_t size = 0;
	if (lzma_stream_buffer_encode(filters, LZMA_CHECK_CRC32, nullptr, (uint8_t const*)data.data(), data.size(),
		(uint8_t*)compressed.data(), &size, compressed.size()) != LZMA_OK)
		return false;
	std::ofstream file(path, std::ios::binary);
	uint64_t raw = data.size();
	file.write("TPESIG2", 8);
	file.write((char const*)&raw, sizeof(raw));
	file.write(compressed.data(), size);
	return (bool)file;
}

bool LibrarySignatures::Load(std::wstring const& path) {
	std::ifstream file(path, std::ios::binary);
	if (!file)
		return false;
	char magic[8]{};
	uint64_t raw = 0;
	file.read(magic, 8);
	file.read((char*)&raw, sizeof(raw));
	if (!file || raw > (1ull << 31))
		return false;
	std::string compressed((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
	if (memcmp(magic, "TPESIG2", 8) == 0)
		return Load2(compressed, raw);
	if (memcmp(magic, "TPESIG1", 8) != 0)
		return false;
	std::string data(raw, '\0');
	DECOMPRESSOR_HANDLE decompressor = nullptr;
	if (!::CreateDecompressor(COMPRESS_ALGORITHM_LZMS, nullptr, &decompressor))
		return false;
	SIZE_T size = 0;
	bool decompressed = ::Decompress(decompressor, compressed.data(), compressed.size(), data.data(), data.size(), &size) && size == raw;
	::CloseDecompressor(decompressor);
	if (!decompressed)
		return false;
	std::istringstream in(data);
	bool ok = true;
	auto get = [&](auto& value) {
		ok = ok && (bool)in.read((char*)&value, sizeof(value));
	};
	auto getString = [&](std::string& text) {
		uint16_t size = 0;
		get(size);
		text.resize(size);
		ok = ok && (size == 0 || (bool)in.read(text.data(), size));
	};
	uint32_t count = 0;
	get(count);
	constexpr uint32_t MaxCount = 10'000'000, MaxSize = 1 << 20;
	if (!ok || count > MaxCount)
		return false;
	std::vector<Signature> loaded;
	loaded.reserve(count);
	for (uint32_t i = 0; i < count && ok; i++) {
		Signature s;
		uint8_t ambiguous = 0;
		uint32_t size = 0;
		get(s.Machine);
		get(ambiguous);
		s.Ambiguous = ambiguous != 0;
		getString(s.Name);
		get(size);
		if (!ok || size > MaxSize)
			return false;
		s.Code.resize(size);
		ok = ok && (size == 0 || (bool)in.read((char*)s.Code.data(), size));
		get(size);
		if (!ok || size > MaxSize)
			return false;
		s.Masked.resize(size);
		for (auto& [offset, n] : s.Masked) {
			get(offset);
			get(n);
			ok = ok && offset + n <= s.Code.size();
		}
		get(size);
		if (!ok || size > MaxSize)
			return false;
		s.Calls.resize(size);
		for (auto& [offset, name] : s.Calls) {
			get(offset);
			getString(name);
			ok = ok && offset + 4 <= s.Code.size();
		}
		if (ok)
			loaded.push_back(std::move(s));
	}
	if (!ok)
		return false;
	m_Signatures.insert(m_Signatures.end(), std::make_move_iterator(loaded.begin()), std::make_move_iterator(loaded.end()));
	m_Indexed = false;
	return true;
}

bool LibrarySignatures::Load2(std::string const& compressed, uint64_t raw) {
	std::string data(raw, '\0');
	uint64_t memory = 256 << 20;
	size_t in = 0, size = 0;
	if (lzma_stream_buffer_decode(&memory, 0, nullptr, (uint8_t const*)compressed.data(), &in, compressed.size(),
		(uint8_t*)data.data(), &size, data.size()) != LZMA_OK || size != raw)
		return false;

	constexpr uint64_t MaxCount = 10'000'000, MaxSize = 1 << 20;
	Reader reader{ data };
	auto count = reader.Varint();
	if (!reader.ok || count > MaxCount)
		return false;
	std::vector<std::string> names;
	names.reserve(count);
	for (uint64_t i = 0; i < count; i++) {
		auto end = reader.data.find('\0');
		if (end == std::string_view::npos)
			return false;
		names.emplace_back(reader.Bytes(end));
		reader.Bytes(1);
	}
	auto nameOf = [&](std::string& name) {
		auto id = reader.Varint();
		if (id < names.size())
			name = names[id];
		else
			reader.ok = false;
	};

	count = reader.Varint();
	if (!reader.ok || count > MaxCount)
		return false;
	std::vector<Signature> loaded(count);
	for (auto& s : loaded) {
		s.Machine = reader.Get<uint16_t>();
		s.Ambiguous = reader.Get<uint8_t>() != 0;
		nameOf(s.Name);
		auto code = reader.Varint(), masked = reader.Varint(), calls = reader.Varint();
		if (!reader.ok || code > MaxSize || masked > MaxSize || calls > MaxSize)
			return false;
		s.Code.resize(code);
		s.Masked.resize(masked);
		s.Calls.resize(calls);
	}
	for (auto& s : loaded) {
		uint64_t at = 0;
		for (auto& [offset, n] : s.Masked) {
			at += reader.Varint();
			n = reader.Get<uint8_t>();
			if (at + n > s.Code.size())
				return false;
			offset = (uint32_t)at;
		}
	}
	for (auto& s : loaded) {
		uint64_t at = 0;
		for (auto& [offset, name] : s.Calls) {
			at += reader.Varint();
			nameOf(name);
			if (at + 4 > s.Code.size())
				return false;
			offset = (uint32_t)at;
		}
	}
	for (auto& s : loaded) {
		auto code = reader.Bytes(s.Code.size());
		if (!reader.ok)
			return false;
		memcpy(s.Code.data(), code.data(), code.size());
	}
	if (!reader.ok)
		return false;
	m_Signatures.insert(m_Signatures.end(), std::make_move_iterator(loaded.begin()), std::make_move_iterator(loaded.end()));
	m_Indexed = false;
	return true;
}

void LibrarySignatures::Index() const {
	if (m_Indexed)
		return;
	m_Index.clear();
	m_Prefixes.clear();
	std::map<uint16_t, std::set<uint32_t>> prefixes;
	for (uint32_t i = 0; i < (uint32_t)m_Signatures.size(); i++) {
		auto const& s = m_Signatures[i];
		auto prefix = Prefix(s);
		m_Index[Key(s.Machine, std::span(s.Code.data(), prefix))].push_back(i);
		prefixes[s.Machine].insert((uint32_t)prefix);
	}
	for (auto const& [machine, set] : prefixes)
		m_Prefixes[machine].assign(set.begin(), set.end());
	m_Indexed = true;
}

LibrarySignatures::Signature const* LibrarySignatures::Find(uint16_t machine, std::span<const uint8_t> code) const {
	Index();
	auto prefixes = m_Prefixes.find(machine);
	if (prefixes == m_Prefixes.end())
		return nullptr;
	Signature const* best = nullptr;
	for (auto prefix : prefixes->second) {
		if (prefix > code.size())
			continue;
		auto it = m_Index.find(Key(machine, code.first(prefix)));
		if (it == m_Index.end())
			continue;
		for (auto i : it->second) {
			auto const& s = m_Signatures[i];
			if (s.Machine != machine || s.Code.size() > code.size() || Prefix(s) != prefix)
				continue;
			// the bytes between those the linker writes
			bool same = true;
			size_t at = 0;
			for (size_t m = 0; m <= s.Masked.size() && same; m++) {
				size_t end = m < s.Masked.size() ? s.Masked[m].first : s.Code.size();
				same = end < at || memcmp(s.Code.data() + at, code.data() + at, end - at) == 0;
				if (m < s.Masked.size())
					at = std::max(at, (size_t)s.Masked[m].first + s.Masked[m].second);
			}
			if (same && (!best || s.Code.size() > best->Code.size()))
				best = &s;
		}
	}
	return best && !best->Ambiguous ? best : nullptr;
}

std::vector<std::pair<uint64_t, std::string>> LibrarySignatures::CallsOf(Signature const& signature, std::span<const uint8_t> code, uint64_t address) {
	std::vector<std::pair<uint64_t, std::string>> calls;
	for (auto const& [offset, name] : signature.Calls) {
		if (offset + 4 > code.size())
			continue;
		int32_t value;
		memcpy(&value, code.data() + offset, 4);
		uint64_t target;
		if (signature.Machine == IMAGE_FILE_MACHINE_ARM64) {
			// b, bl: imm26, in instructions
			int32_t imm = (value & 0x03FFFFFF) << 6 >> 6;
			target = address + offset + (int64_t)imm * 4;
		}
		else
			target = address + offset + 4 + (int64_t)value;
		calls.emplace_back(target, name);
	}
	return calls;
}
