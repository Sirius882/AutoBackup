#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <string_view>
#include <vector>
#include "third_party/nlohmann/json.hpp"

namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using Digest = std::array<unsigned char, 32>;

std::string utf8(const std::wstring& s) {
    if (s.empty()) return {};
    const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(),
                                    static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (!n) throw std::runtime_error("Invalid UTF-16 path");
    std::string result(n, '\0');
    WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
                        result.data(), n, nullptr, nullptr);
    return result;
}

std::wstring wide(const std::string& s) {
    if (s.empty()) return {};
    const int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                    static_cast<int>(s.size()), nullptr, 0);
    if (!n) throw std::runtime_error("Invalid UTF-8 path");
    std::wstring result(n, L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()),
                        result.data(), n);
    return result;
}

std::string display(const fs::path& p) {
    auto s = p.native();
    if (s.starts_with(L"\\\\?\\UNC\\")) s = L"\\\\" + s.substr(8);
    else if (s.starts_with(L"\\\\?\\")) s.erase(0, 4);
    return utf8(s);
}

[[noreturn]] void winError(const char* action, const fs::path& p, DWORD code = GetLastError()) {
    throw std::runtime_error(std::string(action) + ": " + display(p) +
                             " (Win32=" + std::to_string(code) + ")");
}

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    explicit Handle(HANDLE h) : value(h) {}
    ~Handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};

class Logger {
    std::ofstream file;
    std::mutex mutex;
    std::atomic<bool> writeFailed{false};
public:
    explicit Logger(const fs::path& base) {
        fs::create_directories(base / L".cache");
        file.open(base / L".cache" / L"backup.log", std::ios::app | std::ios::binary);
        if (!file) throw std::runtime_error("Cannot open .cache/backup.log");
    }
    template<class... T> void log(T&&... args) {
        std::ostringstream text;
        (text << ... << args);
        SYSTEMTIME now;
        GetLocalTime(&now);
        std::ostringstream line;
        line << std::setfill('0') << now.wYear << '/' << std::setw(2) << now.wMonth << '/'
             << std::setw(2) << now.wDay << ' ' << std::setw(2) << now.wHour << ':'
             << std::setw(2) << now.wMinute << ':' << std::setw(2) << now.wSecond << '.'
             << std::setw(3) << now.wMilliseconds << ' ' << text.str() << '\n';
        std::lock_guard lock(mutex);
        std::cout << line.str();
        file << line.str();
        if (!file && !writeFailed.exchange(true)) std::cerr << "Writing backup.log failed\n";
    }
    bool failed() const { return writeFailed.load(); }
    bool finish() {
        file.flush();
        return !failed() && static_cast<bool>(file);
    }
};

fs::path executableDir() {
    std::wstring buffer(32768, L'\0');
    DWORD n = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (!n || n == buffer.size()) winError("Get executable path", {});
    buffer.resize(n);
    return fs::path(buffer).parent_path();
}

fs::path absolutePath(const fs::path& input) {
    if (input.empty()) throw std::runtime_error("Empty path is not allowed");
    auto inputText = input.native();
    if (inputText.starts_with(L"\\\\?\\UNC\\")) inputText = L"\\\\" + inputText.substr(8);
    else if (inputText.starts_with(L"\\\\?\\")) inputText.erase(0, 4);
    auto p = fs::absolute(fs::path(inputText)).lexically_normal();
    while (p.has_relative_path() && p.filename().empty()) p = p.parent_path();
    auto s = p.native();
    if (!s.starts_with(L"\\\\?\\")) {
        if (s.starts_with(L"\\\\")) s = L"\\\\?\\UNC\\" + s.substr(2);
        else s = L"\\\\?\\" + s;
    }
    return fs::path(s);
}

std::wstring key(const fs::path& p) {
    auto s = p.native();
    if (s.empty()) return s;
    const int n = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(),
                               static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr, 0);
    if (!n) winError("Normalize path", p);
    std::wstring result(n, L'\0');
    if (!LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, s.data(),
                       static_cast<int>(s.size()), result.data(), n, nullptr, nullptr, 0))
        winError("Normalize path", p);
    return result;
}

bool containsPath(const fs::path& parent, const fs::path& child) {
    auto a = key(parent), b = key(child);
    if (!a.ends_with(L'\\')) a += L'\\';
    if (!b.ends_with(L'\\')) b += L'\\';
    return b.starts_with(a);
}

bool overlaps(const fs::path& a, const fs::path& b) {
    return containsPath(a, b) || containsPath(b, a);
}

void checkLeaf(const fs::path& path) {
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
        winError("Inspect path", path, error);
    }
    if (attr & FILE_ATTRIBUTE_REPARSE_POINT)
        throw std::runtime_error("Refusing reparse point: " + display(path));
}

// Reject existing reparse points in ancestors as well as the leaf, before any mutation.
void checkPath(const fs::path& p) {
    auto text = p.native();
    if (text.starts_with(L"\\\\?\\UNC\\")) text = L"\\\\" + text.substr(8);
    else if (text.starts_with(L"\\\\?\\")) text.erase(0, 4);
    const fs::path plain(text);
    fs::path current = plain.root_path();
    auto check = [](const fs::path& part) {
        DWORD attr = GetFileAttributesW(absolutePath(part).c_str());
        if (attr == INVALID_FILE_ATTRIBUTES) {
            DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return;
            winError("Inspect path", part, error);
        }
        if (attr & FILE_ATTRIBUTE_REPARSE_POINT)
            throw std::runtime_error("Refusing reparse point: " + display(part));
    };
    check(current);
    for (const auto& component : plain.relative_path()) {
        current /= component;
        check(current);
    }
}

// Ignore rules are compiled once. Matching uses source-relative, case-folded segments.
struct IgnoreRule {
    bool absolute = false, directoryOnly = false, basenameOnly = false, wildcard = false;
    std::wstring path;
    std::vector<std::wstring> segments;
};

std::vector<std::wstring> pathSegments(const std::wstring& text) {
    std::vector<std::wstring> result;
    size_t start = 0;
    while (start < text.size()) {
        const auto end = text.find(L'\\', start);
        auto part = text.substr(start, end == std::wstring::npos ? end : end - start);
        if (!part.empty()) result.push_back(std::move(part));
        if (end == std::wstring::npos) break;
        start = end + 1;
    }
    return result;
}

IgnoreRule parseIgnoreRule(const std::string& value) {
    if (value.empty() || value.find('\0') != std::string::npos)
        throw std::runtime_error("Empty/NUL ignore rule");
    auto text = wide(value);
    std::replace(text.begin(), text.end(), L'/', L'\\');
    IgnoreRule rule;
    rule.directoryOnly = text.ends_with(L'\\');
    rule.absolute = fs::path(text).is_absolute();
    if (rule.absolute) {
        if (text.find_first_of(L"*?") != std::wstring::npos)
            throw std::runtime_error("Absolute ignore rules must be literal paths: " + value);
        rule.path = key(absolutePath(fs::path(text)));
    } else {
        // A leading slash anchors a relative rule at each configured source root.
        rule.basenameOnly = text.find(L'\\') == std::wstring::npos ||
            (rule.directoryOnly && text.find(L'\\') == text.size() - 1);
        if (text.starts_with(L'\\')) rule.basenameOnly = false;
        rule.segments = pathSegments(key(fs::path(text)));
        rule.wildcard = text.find_first_of(L"*?") != std::wstring::npos;
        if (rule.segments.empty() || text.starts_with(L'!'))
            throw std::runtime_error("Invalid/unsupported ignore rule: " + value);
        for (const auto& part : rule.segments) {
            if (!rule.path.empty()) rule.path += L'\\';
            rule.path += part;
            if (part == L".." || part == L"." || part.find_first_of(L":\"<>|") != std::wstring::npos)
                throw std::runtime_error("Invalid ignore rule: " + value);
            if (part != L"**" && part.find(L"**") != std::wstring::npos)
                throw std::runtime_error("** must occupy a whole path segment: " + value);
        }
    }
    return rule;
}

bool matchSegment(std::wstring_view pattern, std::wstring_view name) {
    size_t p = 0, n = 0, star = std::wstring::npos, retry = 0;
    while (n < name.size()) {
        if (p < pattern.size() && pattern[p] == L'*') { star = p++; retry = n; }
        else if (p < pattern.size() && (pattern[p] == L'?' || pattern[p] == name[n])) { ++p; ++n; }
        else if (star != std::wstring::npos) { p = star + 1; n = ++retry; }
        else return false;
    }
    while (p < pattern.size() && pattern[p] == L'*') ++p;
    return p == pattern.size();
}

bool matchSegments(const std::vector<std::wstring>& pattern,
                   const std::vector<std::wstring>& name) {
    size_t p = 0, n = 0, star = std::wstring::npos, retry = 0;
    while (n < name.size()) {
        if (p < pattern.size() && pattern[p] == L"**") { star = p++; retry = n; }
        else if (p < pattern.size() && matchSegment(pattern[p], name[n])) { ++p; ++n; }
        else if (star != std::wstring::npos) { p = star + 1; n = ++retry; }
        else return false;
    }
    while (p < pattern.size() && pattern[p] == L"**") ++p;
    return p == pattern.size();
}

class IgnoreMatcher {
    std::vector<IgnoreRule> rules;
public:
    bool rootIgnored = false;
    IgnoreMatcher(const std::vector<IgnoreRule>& configured, const fs::path& source) {
        const auto root = key(source);
        for (auto rule : configured) {
            if (rule.absolute) {
                if (containsPath(fs::path(rule.path), source)) { rootIgnored = true; continue; }
                const auto prefix = root + L'\\';
                if (!rule.path.starts_with(prefix)) continue;
                rule.path.erase(0, prefix.size());
                rule.basenameOnly = false;
            }
            rules.push_back(std::move(rule));
        }
    }
    bool matches(const std::wstring& relative, bool directory) const {
        if (rules.empty()) return false;
        std::vector<std::wstring> segments;
        for (const auto& rule : rules) {
            if (rule.directoryOnly && !directory) continue;
            if (rule.basenameOnly) {
                const auto offset = relative.find_last_of(L'\\');
                const auto name = std::wstring_view(relative).substr(offset == std::wstring::npos ? 0 : offset + 1);
                if (matchSegment(rule.segments.front(), name)) return true;
            } else if (!rule.wildcard) {
                // Literal exclusions need no per-entry path splitting or allocations.
                if (relative == rule.path) return true;
            } else {
                if (segments.empty()) segments = pathSegments(relative);
                if (matchSegments(rule.segments, segments)) return true;
            }
        }
        return false;
    }
};

struct Config {
    std::vector<fs::path> sources, targets;
    std::vector<IgnoreRule> ignore;
    unsigned workers = std::max(8u, std::thread::hardware_concurrency() * 2);
};

Config loadConfig(const fs::path& configPath, Logger& logger) {
    using nlohmann::json;
    Config cfg;
    cfg.targets = {L"D:/Backup", L"G:/Backup"};
    if (!fs::exists(configPath)) {
        std::ofstream out(configPath, std::ios::binary);
        out << "[\n  \"C:/FolderA\",\n  \"C:/FolderB\"\n]\n";
        if (!out) throw std::runtime_error("Cannot create list.json");
        logger.log("[初始化] 已生成 list.json 示例配置，请修改源目录。");
    }
    std::ifstream in(configPath, std::ios::binary);
    if (!in) throw std::runtime_error("Cannot read list.json");
    const auto doc = json::parse(in);
    auto paths = [](const json& value) {
        std::vector<fs::path> result;
        if (value.is_null()) return result;
        if (!value.is_array()) throw std::runtime_error("sources/targets must be arrays");
        for (const auto& item : value) {
            const auto s = item.get<std::string>();
            if (s.empty() || s.find('\0') != std::string::npos)
                throw std::runtime_error("Empty/NUL path in configuration");
            auto p = fs::path(wide(s));
            for (const auto& part : p.relative_path())
                if (part.native().find_first_of(L":*?\"<>|") != std::wstring::npos)
                    throw std::runtime_error("Invalid Windows path: " + s);
            result.push_back(absolutePath(p));
        }
        return result;
    };
    if (doc.is_array()) cfg.sources = paths(doc);
    else if (doc.is_object()) {
        if (doc.contains("sources")) cfg.sources = paths(doc.at("sources"));
        if (doc.contains("ignore")) {
            const auto& rules = doc.at("ignore");
            if (!rules.is_array()) throw std::runtime_error("ignore must be an array of strings");
            for (const auto& rule : rules) cfg.ignore.push_back(parseIgnoreRule(rule.get<std::string>()));
        }
        if (doc.contains("targets")) {
            auto targets = paths(doc.at("targets"));
            if (!targets.empty()) cfg.targets = std::move(targets);
        }
        if (doc.contains("workers") && !doc.at("workers").is_null()) {
            if (!doc.at("workers").is_number_integer())
                throw std::runtime_error("workers must be an integer");
            if (doc.at("workers").is_number_unsigned() &&
                doc.at("workers").get<std::uint64_t>() > 1024)
                throw std::runtime_error("workers must be <= 1024");
            auto n = doc.at("workers").get<std::int64_t>();
            if (n > 1024) throw std::runtime_error("workers must be <= 1024");
            if (n > 0) cfg.workers = static_cast<unsigned>(n);
        }
    } else throw std::runtime_error("list.json must contain an array or object");
    for (auto& p : cfg.targets) p = absolutePath(p);
    return cfg;
}

// Validate all destinations together so two sources cannot overwrite each other's backup.
void validateConfig(const Config& cfg) {
    std::vector<fs::path> destinations;
    std::unordered_map<std::wstring, fs::path> names;
    for (const auto& src : cfg.sources) {
        checkPath(src);
        if (!src.has_filename() || src == src.root_path())
            throw std::runtime_error("Source must be a subdirectory: " + display(src));
        if (!names.emplace(key(src.filename()), src).second)
            throw std::runtime_error("Duplicate source folder name: " + display(src.filename()));
        for (const auto& target : cfg.targets) destinations.push_back(target / src.filename());
    }
    for (size_t i = 0; i < destinations.size(); ++i) {
        for (const auto& src : cfg.sources)
            if (overlaps(src, destinations[i]))
                throw std::runtime_error("Source/target overlap: " + display(src) +
                                         " <-> " + display(destinations[i]));
        for (size_t j = 0; j < i; ++j)
            if (overlaps(destinations[j], destinations[i]))
                throw std::runtime_error("Overlapping targets: " + display(destinations[i]));
    }
}

void ensureDirectory(const fs::path& path) {
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) {
        if (!(attributes & FILE_ATTRIBUTE_DIRECTORY))
            throw std::runtime_error("Not a directory: " + display(path));
        return;
    }
    if (CreateDirectoryW(path.c_str(), nullptr)) return;
    DWORD error = GetLastError();
    if (error == ERROR_PATH_NOT_FOUND && path.has_parent_path() && path.parent_path() != path) {
        ensureDirectory(path.parent_path());
        if (CreateDirectoryW(path.c_str(), nullptr)) return;
        error = GetLastError();
    }
    if (error == ERROR_ALREADY_EXISTS &&
        (GetFileAttributesW(path.c_str()) & FILE_ATTRIBUTE_DIRECTORY)) return;
    winError("Create directory", path, error);
}

std::uint64_t ticks(FILETIME t) {
    return (std::uint64_t(t.dwHighDateTime) << 32) | t.dwLowDateTime;
}

struct FileMeta {
    fs::path rel;
    std::wstring normalized;
    std::uint64_t size, modified;
    DWORD attributes;
};

struct Snapshot {
    std::vector<FileMeta> files;
    std::vector<fs::path> dirs;
    std::unordered_map<std::wstring, size_t> fileIndex, dirIndex;
    std::unordered_set<std::wstring> protectedDirs;
    size_t ignored = 0;
};

Snapshot scanDirectory(const fs::path& root, bool source, const IgnoreMatcher& ignore) {
    Snapshot result;
    result.fileIndex.reserve(1024);
    result.dirIndex.reserve(128);
    std::vector<fs::path> pending{fs::path{}};
    while (!pending.empty()) {
        auto rel = std::move(pending.back());
        pending.pop_back();
        const auto full = rel.empty() ? root : root / rel;
        WIN32_FIND_DATAW data;
        auto pattern = full / L"*";
        HANDLE search = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &data,
                                         FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (search == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_PARAMETER)
            search = FindFirstFileExW(pattern.c_str(), FindExInfoBasic, &data,
                                      FindExSearchNameMatch, nullptr, 0);
        if (search == INVALID_HANDLE_VALUE) {
            if (GetLastError() == ERROR_FILE_NOT_FOUND) continue;
            winError("Scan directory", full);
        }
        struct FindGuard { HANDLE h; ~FindGuard() { FindClose(h); } } guard{search};
        do {
            if (wcscmp(data.cFileName, L".") == 0 || wcscmp(data.cFileName, L"..") == 0) continue;
            auto child = rel / data.cFileName;
            auto normalized = key(child);
            if (ignore.matches(normalized, (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)) {
                ++result.ignored;
                // Keep ancestors containing ignored destination entries during mirror cleanup.
                if (!source) {
                    for (auto parent = child.parent_path(); !parent.empty(); parent = parent.parent_path())
                        result.protectedDirs.insert(key(parent));
                }
                continue;
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
                if (source) continue;
                throw std::runtime_error("Target contains reparse point: " + display(root / child));
            }
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (result.fileIndex.contains(normalized) ||
                    !result.dirIndex.emplace(normalized, result.dirs.size()).second)
                    throw std::runtime_error("Case-colliding directories: " + display(root / child));
                result.dirs.push_back(child);
                pending.push_back(std::move(child));
            } else {
                if (result.dirIndex.contains(normalized) ||
                    !result.fileIndex.emplace(normalized, result.files.size()).second)
                    throw std::runtime_error("Case-colliding files: " + display(root / child));
                result.files.push_back({std::move(child), std::move(normalized),
                    (std::uint64_t(data.nFileSizeHigh) << 32) | data.nFileSizeLow,
                    ticks(data.ftLastWriteTime), data.dwFileAttributes});
            }
        } while (FindNextFileW(search, &data));
        if (GetLastError() != ERROR_NO_MORE_FILES) winError("Enumerate directory", full);
    }
    return result;
}

struct SyncStats {
    std::uint64_t copied = 0, updated = 0, fast = 0, sameHash = 0;
    std::uint64_t deletedFiles = 0, deletedDirs = 0, bytes = 0, errors = 0;
    SyncStats& operator+=(const SyncStats& s) {
        copied += s.copied; updated += s.updated; fast += s.fast; sameHash += s.sameHash;
        deletedFiles += s.deletedFiles; deletedDirs += s.deletedDirs;
        bytes += s.bytes; errors += s.errors;
        return *this;
    }
};

bool sameTime(std::uint64_t a, std::uint64_t b) {
    return (a > b ? a - b : b - a) < 10000; // Same <1 ms tolerance as the Go program.
}

bool sameMeta(const FileMeta& a, const FileMeta& b) {
    return a.size == b.size && sameTime(a.modified, b.modified);
}

void verifySource(HANDLE handle, const fs::path& path, const FileMeta& expected) {
    BY_HANDLE_FILE_INFORMATION info;
    if (!GetFileInformationByHandle(handle, &info)) winError("Read source metadata", path);
    const auto size = (std::uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
    if (size != expected.size || ticks(info.ftLastWriteTime) != expected.modified ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
        throw std::runtime_error("Source changed since scan; retry backup: " + display(path));
}

class Sha256 {
    BCRYPT_ALG_HANDLE algorithm = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::vector<unsigned char> object;
    std::vector<unsigned char> buffer;
    static void check(NTSTATUS status) {
        if (status < 0) throw std::runtime_error("Windows SHA-256 failed: " +
                                                std::to_string(static_cast<long>(status)));
    }
public:
    Sha256() : buffer(4 * 1024 * 1024) {
        check(BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0));
        try {
            DWORD size = 0, written = 0;
            check(BCryptGetProperty(algorithm, BCRYPT_OBJECT_LENGTH,
                                   reinterpret_cast<PUCHAR>(&size), sizeof(size), &written, 0));
            object.resize(size);
            check(BCryptCreateHash(algorithm, &hash, object.data(), size, nullptr, 0,
                                  BCRYPT_HASH_REUSABLE_FLAG));
        } catch (...) {
            BCryptCloseAlgorithmProvider(algorithm, 0);
            throw;
        }
    }
    ~Sha256() {
        if (hash) BCryptDestroyHash(hash);
        if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
    }
    Digest compute(const fs::path& path, const FileMeta* expected = nullptr) {
        const DWORD share = expected ? FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE : FILE_SHARE_READ;
        Handle file(CreateFileW(path.c_str(), GENERIC_READ, share, nullptr,
                                OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (file.value == INVALID_HANDLE_VALUE) winError("Open for SHA-256", path);
        if (expected) verifySource(file.value, path, *expected);
        for (;;) {
            DWORD n = 0;
            if (!ReadFile(file.value, buffer.data(), static_cast<DWORD>(buffer.size()), &n, nullptr))
                winError("Read for SHA-256", path);
            if (!n) break;
            check(BCryptHashData(hash, buffer.data(), n, 0));
        }
        Digest digest;
        check(BCryptFinishHash(hash, digest.data(), static_cast<ULONG>(digest.size()), 0));
        if (expected) verifySource(file.value, path, *expected);
        return digest;
    }
};

struct HashSlot { std::once_flag once; Digest digest{}; };

void setTime(const fs::path& path, std::uint64_t modified) {
    Handle file(CreateFileW(path.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (file.value == INVALID_HANDLE_VALUE) winError("Open to set timestamp", path);
    FILETIME time{static_cast<DWORD>(modified), static_cast<DWORD>(modified >> 32)};
    if (!SetFileTime(file.value, nullptr, nullptr, &time)) winError("Set timestamp", path);
}

void removeEntry(const fs::path& path, bool directory) {
    checkLeaf(path);
    const auto remove = directory ? RemoveDirectoryW : DeleteFileW;
    const char* action = directory ? "Delete directory" : "Delete file";
    if (remove(path.c_str())) return;
    DWORD error = GetLastError();
    const DWORD attr = GetFileAttributesW(path.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_READONLY)) {
        if (!SetFileAttributesW(path.c_str(), attr & ~FILE_ATTRIBUTE_READONLY)) winError("Clear read-only", path);
        if (remove(path.c_str())) return;
        error = GetLastError();
        if (!SetFileAttributesW(path.c_str(), attr)) winError("Restore read-only after failed deletion", path);
    }
    winError(action, path, error);
}

void copyFileAtomic(const fs::path& src, const fs::path& dst, const FileMeta& meta) {
    // Ancestors are validated before scanning; verify the leaf again before replacing it.
    checkLeaf(dst);
    Handle source(CreateFileW(src.c_str(), GENERIC_READ,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                              OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (source.value == INVALID_HANDLE_VALUE) winError("Open source", src);
    verifySource(source.value, src, meta);
    static std::atomic<unsigned long long> sequence{0};
    const bool replace = GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES;
    const fs::path temp = replace ? dst.parent_path() / (L".autobackup-" +
        std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(sequence.fetch_add(1)) + L".tmp") : dst;
    bool ownsTemp = false;
    DWORD oldAttributes = INVALID_FILE_ATTRIBUTES;
    try {
        if (meta.size <= 1024 * 1024) {
            Handle output(CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL, nullptr));
            if (output.value == INVALID_HANDLE_VALUE) winError("Create temporary file", temp);
            ownsTemp = true;
            // Small files avoid CopyFileEx's extra stream/attribute discovery.
            thread_local std::array<unsigned char, 64 * 1024> buffer;
            for (;;) {
                DWORD read = 0;
                if (!ReadFile(source.value, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr))
                    winError("Read source", src);
                if (!read) break;
                DWORD offset = 0;
                while (offset < read) {
                    DWORD written = 0;
                    if (!WriteFile(output.value, buffer.data() + offset, read - offset, &written, nullptr))
                        winError("Write temporary file", temp);
                    if (!written) throw std::runtime_error("Zero-byte write: " + display(temp));
                    offset += written;
                }
            }
            FILETIME time{static_cast<DWORD>(meta.modified), static_cast<DWORD>(meta.modified >> 32)};
            if (!SetFileTime(output.value, nullptr, nullptr, &time)) winError("Set timestamp", temp);
            if (!CloseHandle(output.value)) {
                output.value = INVALID_HANDLE_VALUE;
                winError("Close temporary file", temp);
            }
            output.value = INVALID_HANDLE_VALUE;
            DWORD attributes = meta.attributes & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN |
                FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED);
            if (!SetFileAttributesW(temp.c_str(), attributes ? attributes : FILE_ATTRIBUTE_NORMAL))
                winError("Set source attributes", temp);
        } else {
            if (!CopyFileExW(src.c_str(), temp.c_str(), nullptr, nullptr, nullptr, COPY_FILE_FAIL_IF_EXISTS)) {
                const DWORD error = GetLastError();
                ownsTemp = error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS;
                winError("Copy to temporary file", dst, error);
            }
            ownsTemp = true;
        }
        verifySource(source.value, src, meta);
        if (!replace) return;
        checkLeaf(dst);
        oldAttributes = GetFileAttributesW(dst.c_str());
        if (oldAttributes != INVALID_FILE_ATTRIBUTES && (oldAttributes & FILE_ATTRIBUTE_READONLY))
            if (!SetFileAttributesW(dst.c_str(), oldAttributes & ~FILE_ATTRIBUTE_READONLY))
                winError("Clear target read-only", dst);
        if (!MoveFileExW(temp.c_str(), dst.c_str(), MOVEFILE_REPLACE_EXISTING)) winError("Commit file", dst);
    } catch (...) {
        if (ownsTemp) {
            const DWORD attr = GetFileAttributesW(temp.c_str());
            if (attr != INVALID_FILE_ATTRIBUTES) SetFileAttributesW(temp.c_str(), attr & ~FILE_ATTRIBUTE_READONLY);
            DeleteFileW(temp.c_str());
        }
        if (oldAttributes != INVALID_FILE_ATTRIBUTES) SetFileAttributesW(dst.c_str(), oldAttributes);
        throw;
    }
}

SyncStats syncMirror(const fs::path& src, const fs::path& dst, const Snapshot& source,
                     HashSlot* hashes, unsigned workers, Logger& logger, const IgnoreMatcher& ignore) {
    SyncStats stats;
    try {
        checkPath(dst);
        ensureDirectory(dst);
        const auto target = scanDirectory(dst, false, ignore);
        for (const auto& file : target.files) {
            if (!source.fileIndex.contains(file.normalized)) {
                removeEntry(dst / file.rel, false);
                ++stats.deletedFiles;
                logger.log("[删除文件] ", display(dst / file.rel));
            }
        }
        std::vector<fs::path> staleDirs;
        for (const auto& dir : target.dirs)
            if (!source.dirIndex.contains(key(dir)) && !target.protectedDirs.contains(key(dir)))
                staleDirs.push_back(dir);
        std::sort(staleDirs.begin(), staleDirs.end(), [](const auto& a, const auto& b) {
            return a.native().size() > b.native().size();
        });
        for (const auto& dir : staleDirs) {
            checkPath(dst / dir);
            removeEntry(dst / dir, true);
            ++stats.deletedDirs;
            logger.log("[删除目录] ", display(dst / dir));
        }
        for (const auto& dir : source.dirs) {
            if (!target.dirIndex.contains(key(dir))) {
                checkPath(dst / dir);
                ensureDirectory(dst / dir);
            }
        }
        std::vector<size_t> jobs;
        jobs.reserve(source.files.size());
        for (size_t i = 0; i < source.files.size(); ++i) {
            const auto& meta = source.files[i];
            const auto it = target.fileIndex.find(meta.normalized);
            if (it != target.fileIndex.end() && sameMeta(meta, target.files[it->second])) ++stats.fast;
            else jobs.push_back(i);
        }
        if (jobs.empty()) return stats;
        const size_t count = std::min<size_t>(workers, jobs.size());
        std::vector<SyncStats> local(count);
        std::atomic<size_t> next{0};
        std::vector<std::jthread> threads;
        threads.reserve(count);
        for (size_t worker = 0; worker < count; ++worker) {
            threads.emplace_back([&, worker] {
                std::unique_ptr<Sha256> sha;
                for (;;) {
                    const size_t pos = next.fetch_add(1, std::memory_order_relaxed);
                    if (pos >= jobs.size()) break;
                    const size_t i = jobs[pos];
                    const auto& meta = source.files[i];
                    const auto sourcePath = src / meta.rel;
                    const auto destPath = dst / meta.rel;
                    auto& result = local[worker];
                    try {
                        const auto it = target.fileIndex.find(meta.normalized);
                        const bool exists = it != target.fileIndex.end();
                        if (exists && meta.size == target.files[it->second].size) {
                            if (!sha) sha = std::make_unique<Sha256>();
                            checkLeaf(sourcePath);
                            checkLeaf(destPath);
                            std::call_once(hashes[i].once, [&] {
                                hashes[i].digest = sha->compute(sourcePath, &meta);
                            });
                            if (hashes[i].digest == sha->compute(destPath)) {
                                Handle current(CreateFileW(sourcePath.c_str(), GENERIC_READ,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                    nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
                                if (current.value == INVALID_HANDLE_VALUE) winError("Reopen source", sourcePath);
                                verifySource(current.value, sourcePath, meta);
                                setTime(destPath, meta.modified);
                                ++result.sameHash;
                                logger.log("[哈希一致跳过] ", display(destPath));
                                continue;
                            }
                        }
                        copyFileAtomic(sourcePath, destPath, meta);
                        if (exists) ++result.updated; else ++result.copied;
                        result.bytes += meta.size;
                        logger.log(exists ? "[覆盖文件] " : "[新增文件] ", display(destPath),
                                   " (", meta.size, " B)");
                    } catch (const std::exception& e) {
                        ++result.errors;
                        logger.log("[文件错误] ", display(sourcePath), ": ", e.what());
                        // A failed read leaves an unfinished reusable hash state.
                        sha.reset();
                    }
                }
            });
        }
        for (auto& thread : threads) thread.join();
        for (const auto& result : local) stats += result;
    } catch (const std::exception& e) {
        ++stats.errors;
        logger.log("[同步错误] ", display(dst), ": ", e.what());
    }
    return stats;
}

void logStats(Logger& logger, const char* label, const SyncStats& stats, Clock::time_point start) {
    logger.log(label, " 耗时: ", std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count(),
               " ms | 新增: ", stats.copied, " | 覆盖: ", stats.updated, " | 快速跳过: ", stats.fast,
               " | 哈希一致跳过: ", stats.sameHash, " | 删除文件: ", stats.deletedFiles,
               " | 删除目录: ", stats.deletedDirs, " | 写入字节: ", stats.bytes, " | 错误: ", stats.errors);
}

int main() {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    std::ios::sync_with_stdio(false);
    SetConsoleOutputCP(CP_UTF8);
    std::unique_ptr<Logger> runLogger;
    try {
        const auto start = Clock::now();
        const auto base = executableDir();
        runLogger = std::make_unique<Logger>(base);
        auto& logger = *runLogger;
        logger.log("[启动] C++ 镜像备份 | 程序目录: ", display(base));
        const auto cfg = loadConfig(base / L"list.json", logger);
        validateConfig(cfg);
        logger.log("[配置] 源目录: ", cfg.sources.size(), " | 目标: ", cfg.targets.size(),
                   " | 每目标工作线程: ", cfg.workers);
        SyncStats total;
        for (const auto& src : cfg.sources) {
            try {
                const IgnoreMatcher ignore(cfg.ignore, src);
                if (ignore.rootIgnored) {
                    logger.log("[忽略源目录] ", display(src));
                    continue;
                }
                DWORD attributes = GetFileAttributesW(src.c_str());
                if (attributes == INVALID_FILE_ATTRIBUTES) winError("Inspect source", src);
                if (!(attributes & FILE_ATTRIBUTE_DIRECTORY))
                    throw std::runtime_error("Source is not a directory: " + display(src));
                const auto source = scanDirectory(src, true, ignore);
                logger.log("[扫描源] ", display(src), " | 文件: ", source.files.size(),
                           " | 子目录: ", source.dirs.size(), " | 忽略条目: ", source.ignored);
                auto hashes = std::make_unique<HashSlot[]>(source.files.size());
                std::vector<SyncStats> results(cfg.targets.size());
                std::vector<std::jthread> targets;
                targets.reserve(cfg.targets.size());
                for (size_t i = 0; i < cfg.targets.size(); ++i) {
                    targets.emplace_back([&, i] {
                        const auto dst = cfg.targets[i] / src.filename();
                        const auto targetStart = Clock::now();
                        logger.log("[开始同步] ", display(src), " => ", display(dst));
                        results[i] = syncMirror(src, dst, source, hashes.get(), cfg.workers, logger, ignore);
                        logStats(logger, "[完成同步]", results[i], targetStart);
                    });
                }
                for (auto& target : targets) target.join();
                for (const auto& result : results) total += result;
            } catch (const std::exception& e) {
                ++total.errors;
                logger.log("[源目录错误] ", display(src), ": ", e.what(), " | 未清理该源的目标目录");
            }
        }
        logStats(logger, "[总结]", total, start);
        const bool logWritten = logger.finish();
        return total.errors || !logWritten ? 2 : 0;
    } catch (const std::exception& e) {
        if (runLogger) {
            runLogger->log("[致命错误] ", e.what());
            runLogger->finish();
        }
        std::cerr << "[致命错误] " << e.what() << '\n';
        return 1;
    }
}
