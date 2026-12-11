#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace ss {

// One byte of a pattern: either a fixed value or a wildcard (?? in hex strings).
struct PatternByte {
    std::uint8_t value = 0;
    bool wildcard = false;
};

struct StringDef {
    std::string id;                  // "$a"
    std::vector<PatternByte> bytes;
    bool nocase = false;
    bool wide = false;               // UTF-16LE: "abc" -> a\0b\0c\0
};

// Condition expression tree.
struct Expr {
    enum class Kind { And, Or, Not, StringRef, StringAt, CountOf, AnyOf, AllOf, FileSizeLess, FileSizeGreater, True };
    Kind kind = Kind::True;
    std::unique_ptr<Expr> left, right;
    std::string string_id;
    std::uint64_t number = 0;
};

struct Rule {
    std::string name;
    std::map<std::string, std::string> meta;   // severity, description, author, reference...
    std::vector<StringDef> strings;
    std::unique_ptr<Expr> condition;
    std::size_t line = 0;

    std::string severity() const {
        auto it = meta.find("severity");
        return it == meta.end() ? "medium" : it->second;
    }
};

struct ParseError : std::runtime_error {
    std::size_t line;
    ParseError(const std::string& msg, std::size_t l) : std::runtime_error("line " + std::to_string(l) + ": " + msg), line(l) {}
};

// Parses the rule language (see README). Throws ParseError with a line number.
std::vector<Rule> parse_rules(const std::string& source);

// Evaluates a condition given which strings matched and where.
struct MatchInfo {
    std::map<std::string, std::vector<std::size_t>> offsets;  // string id -> start offsets
    std::uint64_t file_size = 0;
};
bool evaluate(const Expr& e, const Rule& rule, const MatchInfo& m);

}  // namespace ss
