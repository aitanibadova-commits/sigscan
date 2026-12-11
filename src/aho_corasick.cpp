#include "ss/aho_corasick.hpp"

#include <queue>
#include <stdexcept>

namespace ss {

std::size_t AhoCorasick::add(std::span<const std::uint8_t> pattern) {
    if (built_) throw std::logic_error("add() after build()");
    if (pattern.empty()) throw std::invalid_argument("empty pattern");
    std::int32_t cur = 0;
    for (std::uint8_t b : pattern) {
        if (nodes_[cur].next[b] < 0) {
            nodes_[cur].next[b] = static_cast<std::int32_t>(nodes_.size());
            nodes_.emplace_back();
        }
        cur = nodes_[cur].next[b];
    }
    std::size_t id = lengths_.size();
    nodes_[cur].out.push_back(static_cast<std::uint32_t>(id));
    lengths_.push_back(pattern.size());
    return id;
}

void AhoCorasick::build() {
    // BFS: compute failure links and turn the trie into a full DFA (goto for every byte),
    // so scanning never has to follow failure links one by one.
    std::queue<std::int32_t> q;
    for (int b = 0; b < 256; ++b) {
        std::int32_t child = nodes_[0].next[b];
        if (child < 0) {
            nodes_[0].next[b] = 0;
        } else {
            nodes_[child].fail = 0;
            q.push(child);
        }
    }
    while (!q.empty()) {
        std::int32_t u = q.front();
        q.pop();
        std::int32_t f = nodes_[u].fail;
        nodes_[u].out_link = nodes_[f].out.empty() ? nodes_[f].out_link : f;
        for (int b = 0; b < 256; ++b) {
            std::int32_t v = nodes_[u].next[b];
            if (v < 0) {
                nodes_[u].next[b] = nodes_[f].next[b];
            } else {
                nodes_[v].fail = nodes_[f].next[b];
                q.push(v);
            }
        }
    }
    built_ = true;
}

void AhoCorasick::scan(std::span<const std::uint8_t> text,
                       const std::function<void(std::size_t, std::size_t)>& on_match) const {
    if (!built_) throw std::logic_error("scan() before build()");
    std::int32_t state = 0;
    for (std::size_t i = 0; i < text.size(); ++i) {
        state = nodes_[state].next[text[i]];
        for (std::int32_t s = nodes_[state].out.empty() ? nodes_[state].out_link : state; s > 0; s = nodes_[s].out_link) {
            for (std::uint32_t id : nodes_[s].out) on_match(id, i + 1);
        }
    }
}

}  // namespace ss
