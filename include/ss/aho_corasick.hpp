#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace ss {

// Aho–Corasick automaton over bytes: finds every occurrence of every pattern in one pass,
// O(text + matches) no matter how many patterns there are.
class AhoCorasick {
public:
    // Returns the pattern id.
    std::size_t add(std::span<const std::uint8_t> pattern);
    void build();

    // callback(pattern_id, end_offset_exclusive)
    void scan(std::span<const std::uint8_t> text, const std::function<void(std::size_t, std::size_t)>& on_match) const;

    std::size_t pattern_count() const { return lengths_.size(); }
    std::size_t pattern_length(std::size_t id) const { return lengths_[id]; }
    std::size_t node_count() const { return nodes_.size(); }

private:
    struct Node {
        std::array<std::int32_t, 256> next;
        std::int32_t fail = 0;
        std::int32_t out_link = -1;      // next node on the fail chain that has outputs
        std::vector<std::uint32_t> out;  // pattern ids ending here
        Node() { next.fill(-1); }
    };
    std::vector<Node> nodes_{1};
    std::vector<std::size_t> lengths_;
    bool built_ = false;
};

}  // namespace ss
