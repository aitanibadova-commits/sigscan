#pragma once

#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <vector>

#include "ss/aho_corasick.hpp"
#include "ss/rules.hpp"

namespace ss {

struct StringHit {
    std::string id;
    std::vector<std::size_t> offsets;  // first few
};

struct RuleMatch {
    const Rule* rule;
    std::vector<StringHit> hits;
};

// Compiles all rules into two Aho–Corasick automata (case-sensitive and nocase) built from
// each string's longest fixed run of bytes ("atom"). Atom hits are then verified against the
// full pattern, wildcards included.
class Scanner {
public:
    explicit Scanner(std::vector<Rule> rules);

    std::vector<RuleMatch> scan(std::span<const std::uint8_t> data) const;
    const std::vector<Rule>& rules() const { return rules_; }

    struct Stats { std::size_t strings = 0, atoms_nodes = 0, nocase_nodes = 0; };
    Stats stats() const;

private:
    struct Compiled {
        std::size_t rule_index;
        std::size_t string_index;
        std::size_t atom_offset;  // where the atom starts inside the pattern
        bool nocase;
    };
    bool verify(const StringDef& s, std::span<const std::uint8_t> data, std::size_t start) const;

    std::vector<Rule> rules_;
    AhoCorasick exact_, nocase_;
    std::vector<Compiled> exact_map_, nocase_map_;
};

struct FileResult {
    std::filesystem::path path;
    std::uint64_t size = 0;
    std::vector<RuleMatch> matches;
    std::string error;
};

struct WalkOptions {
    std::uint64_t max_size = 64ull << 20;  // skip bigger files
    unsigned threads = 0;
};

// Scans files and directories in parallel; results are delivered in path order.
std::vector<FileResult> scan_paths(const Scanner& scanner, const std::vector<std::filesystem::path>& paths,
                                   const WalkOptions& opts, std::size_t* skipped = nullptr);

}  // namespace ss
