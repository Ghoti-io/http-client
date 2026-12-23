/**
 * @file
 *
 * Fuzz the reader of public suffix lists, and what is found with one.
 *
 * The input is a list, a line `====`, and names to look up. What has to hold:
 *
 * - a list is read or refused, with the line that is wrong;
 * - what is registered of a name begins at a label, is not a public suffix, and is all of
 *   itself;
 * - for a list in ASCII, that is what the algorithm on publicsuffix.org says, done here the
 *   slow way, a rule at a time.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <ghoti.io/http-client/http-client.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

using Labels = std::vector<std::string>; // the last one first

void Require(bool held, const char * what) {
  if (!held) {
    std::fprintf(stderr, "invariant: %s\n", what);
    std::abort();
  }
}

std::vector<std::string> Split(const std::string & text, char by) {
  std::vector<std::string> all(1);
  for (const char c : text) {
    if (c == by) {
      all.emplace_back();
    } else {
      all.back() += c;
    }
  }
  return all;
}

Labels Backwards(const std::string & name) {
  Labels all = Split(name, '.');
  std::reverse(all.begin(), all.end());
  return all;
}

struct Rule {
  Labels labels;
  bool exception = false;
};

// The rules of a list that was read, or none when it is not all in ASCII.
std::vector<Rule> RulesOf(const std::string & list) {
  std::vector<Rule> rules;
  for (const std::string & line : Split(list, '\n')) {
    const size_t from = line.find_first_not_of(" \t\r");
    if (from == std::string::npos || line.compare(from, 2, "//") == 0) {
      continue;
    }
    std::string text = line.substr(from, line.find_first_of(" \t\r", from) - from);
    Rule rule;
    if (text[0] == '!') {
      rule.exception = true;
      text.erase(0, 1);
    }
    for (char & c : text) {
      if (static_cast<unsigned char>(c) >= 0x80) {
        return {};
      }
      c = c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    }
    rule.labels = Backwards(text);
    rules.push_back(rule);
  }
  return rules;
}

bool Matches(const Rule & rule, const Labels & name) {
  if (rule.labels.size() > name.size()) {
    return false;
  }
  for (size_t i = 0; i < rule.labels.size(); i++) {
    if (rule.labels[i] != "*" && rule.labels[i] != name[i]) {
      return false;
    }
  }
  return true;
}

// How many labels the public suffix of a name has; 0 when two exceptions disagree, which the
// algorithm leaves open.
size_t SuffixOf(const std::vector<Rule> & rules, const Labels & name) {
  size_t longest = 1; // the rule `*`
  size_t excepted = 0;
  for (const Rule & rule : rules) {
    if (!Matches(rule, name)) {
      continue;
    }
    if (!rule.exception) {
      longest = std::max(longest, rule.labels.size());
    } else if (excepted != 0 && excepted != rule.labels.size() - 1) {
      return 0;
    } else {
      excepted = rule.labels.size() - 1;
    }
  }
  return excepted != 0 ? excepted : longest;
}

void Look(const GHCLI_Suffixes * list, const std::vector<Rule> & rules, const std::string & h) {
  const size_t at = ghcli_suffixes_registrable(list, h.data(), h.size());
  const bool is_public = ghcli_suffixes_is_public(list, h.data(), h.size()) != 0;
  Require(at == GHCLI_SUFFIXES_NONE || at < h.size(), "it is in the name");
  Require(!is_public || at == GHCLI_SUFFIXES_NONE, "nobody registers a public suffix");
  if (at != GHCLI_SUFFIXES_NONE) {
    Require(at == 0 || h[at - 1] == '.', "it begins at a label");
    Require(h.find('.', at) != std::string::npos, "it has more than one");
    Require(ghcli_suffixes_registrable(list, h.data() + at, h.size() - at) == 0,
        "of itself it is all");
  }
  // A URL's host is a name, and it is the only thing that is looked up.
  GHCLI_Url * u = nullptr;
  const std::string text = "http://" + h + "/";
  if (ghcli_url_parse(text.data(), text.size(), nullptr, &u) != GHCLI_OK) {
    return;
  }
  const std::string host(u->host, u->host_len);
  const bool is_name = u->host_kind == GHCLI_HOST_NAME;
  ghcli_url_free(u);
  if (host != h || !is_name) {
    return;
  }
  Require(is_public || at != GHCLI_SUFFIXES_NONE, "a name is the one or the other");
  if (rules.empty() || h.back() == '.') {
    return;
  }
  const Labels name = Backwards(h);
  const size_t suffix = SuffixOf(rules, name);
  if (suffix != 0) {
    const std::string got = is_public ? "" : h.substr(at);
    std::string want;
    for (size_t i = 0; suffix < name.size() && i <= suffix; i++) {
      want = name[i] + (i ? "." : "") + want;
    }
    Require(got == want, "it is what the slow way finds");
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t * data, size_t size) {
  const std::string all(reinterpret_cast<const char *>(data), size);
  const std::string between = "\n====\n";
  const size_t end = all.find(between);
  const std::string text = all.substr(0, end);
  GHCLI_Suffixes * list = nullptr;
  size_t line = 77;
  const GHCLI_Result r = ghcli_suffixes_parse(text.data(), text.size(), nullptr, &list, &line);
  Require(r == GHCLI_OK || r == GHCLI_ERR_INVALID, "only memory can fail otherwise");
  Require((r == GHCLI_OK) == (list != nullptr), "there is a list when it was read");
  Require(line <= Split(text, '\n').size() && (r != GHCLI_OK || line == 0), "a line of it");
  if (list != nullptr && end != std::string::npos) {
    const std::vector<Rule> rules = RulesOf(text);
    for (const std::string & h : Split(all.substr(end + between.size()), '\n')) {
      Look(list, rules, h);
    }
  }
  ghcli_suffixes_release(list);
  return 0;
}
