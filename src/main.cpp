// sigscan: fast signature-based file scanner.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include <unistd.h>

#include "ss/rules.hpp"
#include "ss/scanner.hpp"

namespace fs = std::filesystem;
using namespace ss;

namespace {

std::string read_file(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + p.string());
    std::stringstream s;
    s << in.rdbuf();
    return s.str();
}

std::string json_str(const std::string& s) {
    std::string o = "\"";
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if (static_cast<unsigned char>(c) < 0x20) { char b[8]; std::snprintf(b, sizeof b, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o + "\"";
}

void usage() {
    std::cout << R"(sigscan — signature-based file scanner

usage: sigscan -r <rules> [-r <rules>...] [options] <file|dir>...

  -r, --rules <file|dir>   rule file, or a directory of *.rules files (repeatable)
  -j, --threads <n>        worker threads (default: all cores)
      --max-size <MB>      skip files larger than this (default 64)
      --json               JSON lines output
      --check              only validate the rules and exit
  -q, --quiet              print only matching files

exit codes: 0 nothing found · 1 matches · 2 error
)";
}

}  // namespace

int main(int argc, char** argv) {
    std::vector<fs::path> rule_paths, targets;
    WalkOptions opts;
    bool json = false, check_only = false, quiet = false;
    try {
        for (int i = 1; i < argc; ++i) {
            std::string a = argv[i];
            auto val = [&]() -> std::string {
                if (i + 1 >= argc) throw std::runtime_error("missing value for " + a);
                return argv[++i];
            };
            if (a == "-r" || a == "--rules") rule_paths.emplace_back(val());
            else if (a == "-j" || a == "--threads") opts.threads = static_cast<unsigned>(std::stoul(val()));
            else if (a == "--max-size") opts.max_size = std::stoull(val()) << 20;
            else if (a == "--json") json = true;
            else if (a == "--check") check_only = true;
            else if (a == "-q" || a == "--quiet") quiet = true;
            else if (a == "-h" || a == "--help") { usage(); return 0; }
            else if (!a.empty() && a[0] == '-') throw std::runtime_error("unknown option " + a);
            else targets.emplace_back(a);
        }
        if (rule_paths.empty()) { usage(); return 2; }

        std::vector<Rule> rules;
        for (const auto& rp : rule_paths) {
            std::vector<fs::path> files;
            if (fs::is_directory(rp)) {
                for (auto& e : fs::directory_iterator(rp))
                    if (e.path().extension() == ".rules") files.push_back(e.path());
                std::sort(files.begin(), files.end());
            } else {
                files.push_back(rp);
            }
            for (const auto& f : files) {
                try {
                    auto parsed = parse_rules(read_file(f));
                    for (auto& r : parsed) rules.push_back(std::move(r));
                } catch (const ParseError& e) {
                    std::cerr << f.string() << ":" << e.what() << "\n";
                    return 2;
                }
            }
        }

        auto t0 = std::chrono::steady_clock::now();
        Scanner scanner(std::move(rules));
        auto st = scanner.stats();
        if (check_only) {
            std::cout << scanner.rules().size() << " rules, " << st.strings << " strings OK\n";
            return 0;
        }
        if (targets.empty()) throw std::runtime_error("nothing to scan");

        std::size_t skipped = 0;
        auto results = scan_paths(scanner, targets, opts, &skipped);
        double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();

        const bool color = ::isatty(1) && !json;
        std::size_t matched_files = 0;
        std::uint64_t bytes = 0;
        for (const auto& r : results) {
            bytes += r.size;
            if (!r.error.empty() && !quiet) std::cerr << "warning: " << r.path.string() << ": " << r.error << "\n";
            if (r.matches.empty()) continue;
            ++matched_files;
            for (const auto& m : r.matches) {
                if (json) {
                    std::cout << "{\"file\":" << json_str(r.path.string()) << ",\"rule\":" << json_str(m.rule->name)
                              << ",\"severity\":" << json_str(m.rule->severity()) << ",\"strings\":{";
                    for (std::size_t i = 0; i < m.hits.size(); ++i) {
                        std::cout << (i ? "," : "") << json_str(m.hits[i].id) << ":[";
                        for (std::size_t k = 0; k < m.hits[i].offsets.size(); ++k)
                            std::cout << (k ? "," : "") << m.hits[i].offsets[k];
                        std::cout << "]";
                    }
                    std::cout << "}}\n";
                } else {
                    std::string sev = m.rule->severity();
                    const char* c = sev == "critical" ? "\033[1;97;41m" : sev == "high" ? "\033[31m" : sev == "medium" ? "\033[33m" : "\033[36m";
                    std::cout << (color ? c : "") << m.rule->name << (color ? "\033[0m" : "") << " " << r.path.string();
                    if (!quiet) {
                        std::cout << "  [";
                        for (std::size_t i = 0; i < m.hits.size(); ++i) {
                            char off[32];
                            std::snprintf(off, sizeof off, "0x%zx", m.hits[i].offsets[0]);
                            std::cout << (i ? ", " : "") << m.hits[i].id << "@" << off;
                        }
                        std::cout << "]";
                    }
                    std::cout << "\n";
                }
            }
        }
        if (!json && !quiet) {
            std::fprintf(stderr, "%zu files, %.1f MB in %.2fs (%.0f MB/s), %zu matched, %zu skipped (too large)\n",
                         results.size(), double(bytes) / 1048576, secs, double(bytes) / 1048576 / std::max(secs, 1e-6),
                         matched_files, skipped);
        }
        return matched_files ? 1 : 0;
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 2;
    }
}
