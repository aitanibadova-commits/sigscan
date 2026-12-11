#include "ss/scanner.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <fstream>
#include <thread>

namespace fs = std::filesystem;

namespace ss {
namespace {

std::uint8_t lower(std::uint8_t c) { return static_cast<std::uint8_t>(std::tolower(c)); }

// Longest run of non-wildcard bytes: the part we can feed to Aho–Corasick.
std::pair<std::size_t, std::size_t> longest_fixed_run(const std::vector<PatternByte>& p) {
    std::size_t best_start = 0, best_len = 0, start = 0;
    for (std::size_t i = 0; i <= p.size(); ++i) {
        if (i == p.size() || p[i].wildcard) {
            if (i - start > best_len) { best_start = start; best_len = i - start; }
            start = i + 1;
        }
    }
    return {best_start, best_len};
}

constexpr std::size_t kMaxOffsetsKept = 8;

}  // namespace

Scanner::Scanner(std::vector<Rule> rules) : rules_(std::move(rules)) {
    for (std::size_t r = 0; r < rules_.size(); ++r) {
        for (std::size_t s = 0; s < rules_[r].strings.size(); ++s) {
            const StringDef& def = rules_[r].strings[s];
            auto [off, len] = longest_fixed_run(def.bytes);
            std::vector<std::uint8_t> atom;
            for (std::size_t i = off; i < off + len; ++i)
                atom.push_back(def.nocase ? lower(def.bytes[i].value) : def.bytes[i].value);
            if (def.nocase) {
                nocase_.add(atom);
                nocase_map_.push_back({r, s, off, true});
            } else {
                exact_.add(atom);
                exact_map_.push_back({r, s, off, false});
            }
        }
    }
    exact_.build();
    nocase_.build();
}

Scanner::Stats Scanner::stats() const {
    return {exact_map_.size() + nocase_map_.size(), exact_.node_count(), nocase_.node_count()};
}

bool Scanner::verify(const StringDef& s, std::span<const std::uint8_t> data, std::size_t start) const {
    if (start + s.bytes.size() > data.size()) return false;
    for (std::size_t i = 0; i < s.bytes.size(); ++i) {
        const PatternByte& b = s.bytes[i];
        if (b.wildcard) continue;
        std::uint8_t d = data[start + i];
        if (s.nocase ? lower(d) != lower(b.value) : d != b.value) return false;
    }
    return true;
}

std::vector<RuleMatch> Scanner::scan(std::span<const std::uint8_t> data) const {
    // per rule, per string: start offsets of verified matches
    std::vector<std::vector<std::vector<std::size_t>>> found(rules_.size());
    for (std::size_t r = 0; r < rules_.size(); ++r) found[r].resize(rules_[r].strings.size());

    auto on_hit = [&](const std::vector<Compiled>& map, const AhoCorasick& ac) {
        return [&](std::size_t id, std::size_t end) {
            const Compiled& c = map[id];
            std::size_t atom_start = end - ac.pattern_length(id);
            if (atom_start < c.atom_offset) return;
            std::size_t start = atom_start - c.atom_offset;
            auto& offsets = found[c.rule_index][c.string_index];
            if (offsets.size() >= kMaxOffsetsKept) return;
            if (verify(rules_[c.rule_index].strings[c.string_index], data, start)) offsets.push_back(start);
        };
    };

    if (exact_.pattern_count()) exact_.scan(data, on_hit(exact_map_, exact_));
    if (nocase_.pattern_count()) {
        std::vector<std::uint8_t> lowered(data.size());
        std::transform(data.begin(), data.end(), lowered.begin(), lower);
        nocase_.scan(lowered, on_hit(nocase_map_, nocase_));
    }

    std::vector<RuleMatch> out;
    for (std::size_t r = 0; r < rules_.size(); ++r) {
        MatchInfo info;
        info.file_size = data.size();
        for (std::size_t s = 0; s < rules_[r].strings.size(); ++s) {
            auto& offs = found[r][s];
            std::sort(offs.begin(), offs.end());
            offs.erase(std::unique(offs.begin(), offs.end()), offs.end());
            info.offsets[rules_[r].strings[s].id] = offs;
        }
        if (!evaluate(*rules_[r].condition, rules_[r], info)) continue;
        RuleMatch m{&rules_[r], {}};
        for (auto& [id, offs] : info.offsets)
            if (!offs.empty()) m.hits.push_back({id, offs});
        out.push_back(std::move(m));
    }
    return out;
}

std::vector<FileResult> scan_paths(const Scanner& scanner, const std::vector<fs::path>& paths, const WalkOptions& opts,
                                   std::size_t* skipped) {
    std::vector<fs::path> files;
    std::size_t skip = 0;
    for (const auto& p : paths) {
        std::error_code ec;
        if (fs::is_regular_file(p, ec)) {
            files.push_back(p);
        } else if (fs::is_directory(p, ec)) {
            for (fs::recursive_directory_iterator it(p, fs::directory_options::skip_permission_denied, ec), end;
                 it != end; it.increment(ec)) {
                if (ec) { ec.clear(); continue; }
                if (it->is_regular_file(ec) && !it->is_symlink(ec)) files.push_back(it->path());
            }
        }
    }
    std::sort(files.begin(), files.end());

    std::vector<FileResult> results(files.size());
    std::atomic<std::size_t> next{0}, skipped_count{0};
    auto worker = [&] {
        std::vector<std::uint8_t> buf;
        for (std::size_t i; (i = next.fetch_add(1)) < files.size();) {
            FileResult& res = results[i];
            res.path = files[i];
            std::error_code ec;
            res.size = fs::file_size(files[i], ec);
            if (ec) { res.error = ec.message(); continue; }
            if (res.size > opts.max_size) { ++skipped_count; continue; }
            std::ifstream in(files[i], std::ios::binary);
            if (!in) { res.error = "cannot open"; continue; }
            buf.resize(res.size);
            in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(res.size));
            buf.resize(static_cast<std::size_t>(in.gcount()));
            res.matches = scanner.scan(buf);
        }
    };
    unsigned n = opts.threads ? opts.threads : std::max(1u, std::thread::hardware_concurrency());
    std::vector<std::thread> pool;
    for (unsigned t = 1; t < n; ++t) pool.emplace_back(worker);
    worker();
    for (auto& t : pool) t.join();

    skip += skipped_count;
    if (skipped) *skipped = skip;
    return results;
}

}  // namespace ss
