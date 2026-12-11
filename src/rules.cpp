// Rule language parser: a small, YARA-inspired syntax.
//
//   rule Name {
//     meta:
//       severity = "high"
//       description = "..."
//     strings:
//       $a = "text" nocase wide
//       $b = { 4D 5A ?? 00 }
//     condition:
//       $a and ($b or 2 of them) and filesize < 2MB
//   }
#include "ss/rules.hpp"

#include <algorithm>
#include <cctype>
#include <set>

namespace ss {
namespace {

enum class Tok { Ident, String, Hex, Number, LBrace, RBrace, LParen, RParen, Colon, Equals, Less, Greater, End };

struct Token {
    Tok type;
    std::string text;
    std::size_t line;
    std::uint64_t number = 0;
};

class Lexer {
public:
    explicit Lexer(const std::string& s) : s_(s) {}

    Token next() {
        bool hex_allowed = expect_hex_;
        expect_hex_ = false;
        skip_space_and_comments();
        if (i_ >= s_.size()) return {Tok::End, "", line_};
        char c = s_[i_];
        std::size_t line = line_;
        switch (c) {
            case '{':
                if (hex_allowed) return hex();
                ++i_; return {Tok::LBrace, "{", line};
            case '}': ++i_; return {Tok::RBrace, "}", line};
            case '(': ++i_; return {Tok::LParen, "(", line};
            case ')': ++i_; return {Tok::RParen, ")", line};
            case ':': ++i_; return {Tok::Colon, ":", line};
            case '=': ++i_; return {Tok::Equals, "=", line};
            case '<': ++i_; return {Tok::Less, "<", line};
            case '>': ++i_; return {Tok::Greater, ">", line};
            case '"': return string();
            default: break;
        }
        if (std::isdigit(static_cast<unsigned char>(c))) return number();
        if (std::isalpha(static_cast<unsigned char>(c)) || c == '_' || c == '$') {
            std::size_t start = i_++;
            while (i_ < s_.size() && (std::isalnum(static_cast<unsigned char>(s_[i_])) || s_[i_] == '_')) ++i_;
            return {Tok::Ident, s_.substr(start, i_ - start), line};
        }
        throw ParseError(std::string("unexpected character '") + c + "'", line_);
    }

    void expect_hex() { expect_hex_ = true; }  // next '{' starts a hex string, not a block

private:
    void skip_space_and_comments() {
        while (i_ < s_.size()) {
            if (s_[i_] == '\n') { ++line_; ++i_; }
            else if (std::isspace(static_cast<unsigned char>(s_[i_]))) ++i_;
            else if (s_.compare(i_, 2, "//") == 0) { while (i_ < s_.size() && s_[i_] != '\n') ++i_; }
            else if (s_.compare(i_, 2, "/*") == 0) {
                auto end = s_.find("*/", i_ + 2);
                if (end == std::string::npos) throw ParseError("unterminated comment", line_);
                line_ += static_cast<std::size_t>(std::count(s_.begin() + long(i_), s_.begin() + long(end), '\n'));
                i_ = end + 2;
            } else break;
        }
    }

    Token string() {
        std::size_t line = line_;
        std::string out;
        ++i_;
        while (true) {
            if (i_ >= s_.size() || s_[i_] == '\n') throw ParseError("unterminated string", line);
            char c = s_[i_++];
            if (c == '"') break;
            if (c != '\\') { out += c; continue; }
            if (i_ >= s_.size()) throw ParseError("bad escape", line);
            char e = s_[i_++];
            switch (e) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case '0': out += '\0'; break;
                case '\\': out += '\\'; break;
                case '"': out += '"'; break;
                case 'x': {
                    if (i_ + 2 > s_.size() || !std::isxdigit(static_cast<unsigned char>(s_[i_])) ||
                        !std::isxdigit(static_cast<unsigned char>(s_[i_ + 1])))
                        throw ParseError("bad \\x escape", line);
                    out += static_cast<char>(std::stoi(s_.substr(i_, 2), nullptr, 16));
                    i_ += 2;
                    break;
                }
                default: throw ParseError(std::string("unknown escape \\") + e, line);
            }
        }
        return {Tok::String, out, line};
    }

    Token hex() {
        std::size_t line = line_;
        auto end = s_.find('}', i_);
        if (end == std::string::npos) throw ParseError("unterminated hex string", line);
        std::string body = s_.substr(i_ + 1, end - i_ - 1);
        line_ += static_cast<std::size_t>(std::count(body.begin(), body.end(), '\n'));
        i_ = end + 1;
        return {Tok::Hex, body, line};
    }

    Token number() {
        std::size_t line = line_;
        std::size_t start = i_;
        std::uint64_t v = 0;
        if (s_.compare(i_, 2, "0x") == 0) {
            i_ += 2;
            while (i_ < s_.size() && std::isxdigit(static_cast<unsigned char>(s_[i_]))) ++i_;
            v = std::stoull(s_.substr(start + 2, i_ - start - 2), nullptr, 16);
        } else {
            while (i_ < s_.size() && std::isdigit(static_cast<unsigned char>(s_[i_]))) ++i_;
            v = std::stoull(s_.substr(start, i_ - start));
        }
        if (s_.compare(i_, 2, "KB") == 0) { v <<= 10; i_ += 2; }
        else if (s_.compare(i_, 2, "MB") == 0) { v <<= 20; i_ += 2; }
        return {Tok::Number, s_.substr(start, i_ - start), line, v};
    }

    const std::string& s_;
    std::size_t i_ = 0;
    std::size_t line_ = 1;
    bool expect_hex_ = false;
};

class Parser {
public:
    explicit Parser(const std::string& src) : lex_(src) { advance(); }

    std::vector<Rule> rules() {
        std::vector<Rule> out;
        std::set<std::string> names;
        while (tok_.type != Tok::End) {
            Rule r = rule();
            if (!names.insert(r.name).second) throw ParseError("duplicate rule name " + r.name, r.line);
            out.push_back(std::move(r));
        }
        return out;
    }

private:
    void advance() { tok_ = lex_.next(); }

    Token expect(Tok t, const char* what) {
        if (tok_.type != t) throw ParseError(std::string("expected ") + what + ", got '" + tok_.text + "'", tok_.line);
        Token got = tok_;
        advance();
        return got;
    }

    bool is_word(const char* w) const { return tok_.type == Tok::Ident && tok_.text == w; }

    Rule rule() {
        if (!is_word("rule")) throw ParseError("expected 'rule'", tok_.line);
        Rule r;
        r.line = tok_.line;
        advance();
        r.name = expect(Tok::Ident, "rule name").text;
        expect(Tok::LBrace, "'{'");

        while (tok_.type != Tok::RBrace) {
            Token section = expect(Tok::Ident, "section name");
            expect(Tok::Colon, "':'");
            if (section.text == "meta") meta(r);
            else if (section.text == "strings") strings(r);
            else if (section.text == "condition") r.condition = or_expr(r);
            else throw ParseError("unknown section '" + section.text + "'", section.line);
        }
        advance();
        if (!r.condition) throw ParseError("rule " + r.name + " has no condition", r.line);
        return r;
    }

    void meta(Rule& r) {
        while (tok_.type == Tok::Ident && !is_section_start()) {
            std::string key = tok_.text;
            advance();
            expect(Tok::Equals, "'='");
            if (tok_.type != Tok::String && tok_.type != Tok::Number && tok_.type != Tok::Ident)
                throw ParseError("expected a value for " + key, tok_.line);
            r.meta[key] = tok_.text;
            advance();
        }
        static const std::set<std::string> ok = {"low", "medium", "high", "critical"};
        if (r.meta.count("severity") && !ok.count(r.meta["severity"]))
            throw ParseError("severity must be low, medium, high or critical", r.line);
    }

    bool is_section_start() {
        return tok_.type == Tok::Ident && (tok_.text == "meta" || tok_.text == "strings" || tok_.text == "condition");
    }

    void strings(Rule& r) {
        while (tok_.type == Tok::Ident && tok_.text[0] == '$') {
            StringDef s;
            s.id = tok_.text;
            std::size_t line = tok_.line;
            for (auto& existing : r.strings)
                if (existing.id == s.id) throw ParseError("duplicate string " + s.id, line);
            advance();
            if (tok_.type != Tok::Equals) throw ParseError("expected '=' after " + s.id, tok_.line);
            lex_.expect_hex();
            advance();
            if (tok_.type == Tok::String) {
                for (unsigned char c : tok_.text) s.bytes.push_back({c, false});
                advance();
                while (is_word("nocase") || is_word("wide") || is_word("ascii")) {
                    if (is_word("nocase")) s.nocase = true;
                    if (is_word("wide")) s.wide = true;
                    advance();
                }
            } else if (tok_.type == Tok::Hex) {
                s.bytes = parse_hex(tok_.text, line);
                advance();
            } else {
                throw ParseError("expected a string or hex pattern for " + s.id, line);
            }
            if (s.bytes.empty()) throw ParseError(s.id + " is empty", line);
            if (s.wide) {
                std::vector<PatternByte> w;
                for (auto b : s.bytes) { w.push_back(b); w.push_back({0, false}); }
                s.bytes = std::move(w);
            }
            bool has_fixed = std::any_of(s.bytes.begin(), s.bytes.end(), [](auto& b) { return !b.wildcard; });
            if (!has_fixed) throw ParseError(s.id + " has only wildcards", line);
            r.strings.push_back(std::move(s));
        }
    }

    static std::vector<PatternByte> parse_hex(const std::string& body, std::size_t line) {
        std::vector<PatternByte> out;
        std::string digits;
        for (char c : body) {
            if (std::isspace(static_cast<unsigned char>(c))) continue;
            if (!std::isxdigit(static_cast<unsigned char>(c)) && c != '?')
                throw ParseError(std::string("bad character in hex string: '") + c + "'", line);
            digits += c;
        }
        if (digits.size() % 2) throw ParseError("odd number of hex digits", line);
        for (std::size_t i = 0; i < digits.size(); i += 2) {
            std::string pair = digits.substr(i, 2);
            if (pair == "??") out.push_back({0, true});
            else if (pair.find('?') != std::string::npos) throw ParseError("half-byte wildcards are not supported", line);
            else out.push_back({static_cast<std::uint8_t>(std::stoi(pair, nullptr, 16)), false});
        }
        return out;
    }

    // condition grammar:
    //   or   := and ("or" and)*
    //   and  := not ("and" not)*
    //   not  := "not" not | atom
    //   atom := "(" or ")" | $id ["at" N] | N "of" "them" | "any" "of" "them" | "all" "of" "them"
    //         | "filesize" ("<"|">") N | "true"
    std::unique_ptr<Expr> or_expr(const Rule& r) {
        auto left = and_expr(r);
        while (is_word("or")) {
            advance();
            auto e = std::make_unique<Expr>();
            e->kind = Expr::Kind::Or;
            e->left = std::move(left);
            e->right = and_expr(r);
            left = std::move(e);
        }
        return left;
    }

    std::unique_ptr<Expr> and_expr(const Rule& r) {
        auto left = not_expr(r);
        while (is_word("and")) {
            advance();
            auto e = std::make_unique<Expr>();
            e->kind = Expr::Kind::And;
            e->left = std::move(left);
            e->right = not_expr(r);
            left = std::move(e);
        }
        return left;
    }

    std::unique_ptr<Expr> not_expr(const Rule& r) {
        if (is_word("not")) {
            advance();
            auto e = std::make_unique<Expr>();
            e->kind = Expr::Kind::Not;
            e->left = not_expr(r);
            return e;
        }
        return atom(r);
    }

    void expect_of_them() {
        if (!is_word("of")) throw ParseError("expected 'of'", tok_.line);
        advance();
        if (!is_word("them")) throw ParseError("expected 'them'", tok_.line);
        advance();
    }

    std::unique_ptr<Expr> atom(const Rule& r) {
        auto e = std::make_unique<Expr>();
        std::size_t line = tok_.line;
        if (tok_.type == Tok::LParen) {
            advance();
            e = or_expr(r);
            expect(Tok::RParen, "')'");
            return e;
        }
        if (tok_.type == Tok::Ident && tok_.text[0] == '$') {
            e->string_id = tok_.text;
            bool known = std::any_of(r.strings.begin(), r.strings.end(), [&](auto& s) { return s.id == e->string_id; });
            if (!known) throw ParseError("undefined string " + e->string_id, line);
            advance();
            e->kind = Expr::Kind::StringRef;
            if (is_word("at")) {
                advance();
                e->kind = Expr::Kind::StringAt;
                e->number = expect(Tok::Number, "offset").number;
            }
            return e;
        }
        if (tok_.type == Tok::Number) {
            e->kind = Expr::Kind::CountOf;
            e->number = tok_.number;
            advance();
            expect_of_them();
            if (e->number > r.strings.size()) throw ParseError("rule has fewer strings than required", line);
            return e;
        }
        if (is_word("any") || is_word("all")) {
            e->kind = is_word("any") ? Expr::Kind::AnyOf : Expr::Kind::AllOf;
            advance();
            expect_of_them();
            return e;
        }
        if (is_word("filesize")) {
            advance();
            if (tok_.type == Tok::Less) e->kind = Expr::Kind::FileSizeLess;
            else if (tok_.type == Tok::Greater) e->kind = Expr::Kind::FileSizeGreater;
            else throw ParseError("expected '<' or '>' after filesize", tok_.line);
            advance();
            e->number = expect(Tok::Number, "size").number;
            return e;
        }
        if (is_word("true")) { advance(); e->kind = Expr::Kind::True; return e; }
        throw ParseError("unexpected '" + tok_.text + "' in condition", line);
    }

    Lexer lex_;
    Token tok_{Tok::End, "", 0};
};

}  // namespace

std::vector<Rule> parse_rules(const std::string& source) { return Parser(source).rules(); }

bool evaluate(const Expr& e, const Rule& rule, const MatchInfo& m) {
    auto matched = [&](const std::string& id) {
        auto it = m.offsets.find(id);
        return it != m.offsets.end() && !it->second.empty();
    };
    auto count = [&] {
        std::size_t n = 0;
        for (auto& s : rule.strings) n += matched(s.id);
        return n;
    };
    switch (e.kind) {
        case Expr::Kind::And: return evaluate(*e.left, rule, m) && evaluate(*e.right, rule, m);
        case Expr::Kind::Or: return evaluate(*e.left, rule, m) || evaluate(*e.right, rule, m);
        case Expr::Kind::Not: return !evaluate(*e.left, rule, m);
        case Expr::Kind::StringRef: return matched(e.string_id);
        case Expr::Kind::StringAt: {
            auto it = m.offsets.find(e.string_id);
            return it != m.offsets.end() &&
                   std::find(it->second.begin(), it->second.end(), e.number) != it->second.end();
        }
        case Expr::Kind::CountOf: return count() >= e.number;
        case Expr::Kind::AnyOf: return count() >= 1;
        case Expr::Kind::AllOf: return count() == rule.strings.size();
        case Expr::Kind::FileSizeLess: return m.file_size < e.number;
        case Expr::Kind::FileSizeGreater: return m.file_size > e.number;
        case Expr::Kind::True: return true;
    }
    return false;
}

}  // namespace ss
