/**
 * @file
 *
 * The cache's store in memory, and what is written about a response.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <cstring>
#include <string>
#include <vector>

#include <ghoti.io/cutil/allocator.h>

#include "../../src/cache/object.h"
#include "../../src/cache/store.h"
#include "counting_allocator.h"

namespace {

struct Ask : GHCLI_CacheAsk {
  std::vector<GHCLI_CacheEntry> entries;
  std::vector<std::string> abouts;
  std::string data;
  Ask() : GHCLI_CacheAsk{} {
    found = [](GHCLI_CacheAsk * a, const GHCLI_CacheEntry * e, size_t n) {
      Ask * me = static_cast<Ask *>(a);
      for (size_t i = 0; i < n; i++) {
        me->entries.push_back(e[i]);
        me->abouts.emplace_back(reinterpret_cast<const char *>(e[i].about), e[i].about_len);
      }
    };
    got = [](GHCLI_CacheAsk * a, const uint8_t * data, size_t len) {
      static_cast<Ask *>(a)->data.assign(reinterpret_cast<const char *>(data), data ? len : 0);
    };
  }
};

const uint8_t * bytes(const std::string & s) {
  return reinterpret_cast<const uint8_t *>(s.data());
}

struct Store {
  counting_allocator::Counting count;
  GHCLI_CacheStore s{};
  Store(uint64_t max_bytes, uint64_t max_entry) {
    EXPECT_EQ(ghcli_cache_memory(&count.allocator, max_bytes, max_entry, &s), GHCLI_OK);
  }
  ~Store() {
    s.destroy(s.user);
    EXPECT_EQ(count.allocations.load(), count.frees.load());
    EXPECT_EQ(count.Damaged(), 0u);
  }
  GHCLI_CacheWrite * begin(const std::string & key) {
    return s.begin(s.user, bytes(key), key.size());
  }
  bool append(GHCLI_CacheWrite * w, const std::string & data) {
    return s.append(s.user, w, bytes(data), data.size()) != 0;
  }
  void commit(GHCLI_CacheWrite * w, const std::string & about, uint64_t instead_of = 0) {
    s.commit(s.user, w, bytes(about), about.size(), instead_of);
  }
  bool put(const std::string & key, const std::string & about, size_t content,
      uint64_t instead_of = 0) {
    GHCLI_CacheWrite * w = begin(key);
    if (w == nullptr) {
      return false;
    }
    if (!append(w, std::string(content, 'c'))) {
      s.drop(s.user, w);
      return false;
    }
    commit(w, about, instead_of);
    return true;
  }
  Ask find(const std::string & key, size_t most = 16) {
    Ask a;
    s.find(s.user, bytes(key), key.size(), most, &a);
    return a;
  }
  std::string abouts(const std::string & key) {
    std::string all;
    for (const std::string & a : find(key).abouts) {
      all += a + ";";
    }
    return all;
  }
  std::string read(uint64_t id, uint64_t at, size_t most) {
    Ask a;
    s.read(s.user, id, at, most, &a);
    return a.data;
  }
  uint64_t held() {
    return ghcli_cache_memory_bytes(&s);
  }
};

} // namespace

TEST(CacheStore, WhatIsCommittedIsFoundNewestFirstAndReadInPieces) {
  Store st(1 << 20, 1 << 19);
  GHCLI_CacheWrite * w = st.begin("k");
  ASSERT_NE(w, nullptr);
  EXPECT_TRUE(st.find("k").entries.empty()) << "[check: cache-store-whole]";
  std::string content(40000, 'a');
  content += "end";
  EXPECT_TRUE(st.append(w, content.substr(0, 10)));
  EXPECT_TRUE(st.append(w, content.substr(10)));
  st.commit(w, "one");
  EXPECT_TRUE(st.put("k", "two", 1));
  EXPECT_TRUE(st.put("other", "three", 1));
  EXPECT_EQ(st.abouts("k"), "two;one;") << "[check: cache-store-order]";
  EXPECT_EQ(st.find("k", 1).entries.size(), 1u) << "[check: cache-store-most]";
  const Ask a = st.find("k");
  ASSERT_EQ(a.entries.size(), 2u);
  EXPECT_EQ(a.entries[1].content_len, content.size());
  std::string back;
  while (back.size() < content.size()) {
    const std::string piece = st.read(a.entries[1].id, back.size(), 100000);
    ASSERT_FALSE(piece.empty()) << "[check: cache-store-read]";
    back += piece;
  }
  EXPECT_TRUE(back == content);
  EXPECT_EQ(st.read(a.entries[1].id, 5, 3), "aaa");
  EXPECT_EQ(st.read(a.entries[1].id, content.size(), 3), "");
  EXPECT_EQ(st.read(9999, 0, 3), "");
}

TEST(CacheStore, TheLeastRecentlyUsedGoesWhenThereIsNoRoom) {
  Store st(70000, 30000);
  EXPECT_TRUE(st.put("a", "a", 20000));
  EXPECT_TRUE(st.put("b", "b", 20000));
  EXPECT_TRUE(st.put("c", "c", 20000));
  const Ask a = st.find("a");
  ASSERT_EQ(a.entries.size(), 1u);
  EXPECT_FALSE(st.read(a.entries[0].id, 0, 1).empty());
  EXPECT_TRUE(st.put("d", "d", 20000));
  EXPECT_EQ(st.abouts("a"), "a;") << "[check: cache-store-used]";
  EXPECT_EQ(st.abouts("b"), "");
  EXPECT_EQ(st.abouts("d"), "d;");
  EXPECT_LE(st.held(), 70000u) << "[check: cache-store-bound]";
}

TEST(CacheStore, ALargerOneThanMayBeIsNotKept) {
  Store st(1 << 20, 30000);
  EXPECT_FALSE(st.put("a", "a", 30000)) << "[check: cache-store-entry]";
  EXPECT_EQ(st.held(), 0u) << "[check: cache-store-dropped]";
}

TEST(CacheStore, WhatIsRemovedOrClearedIsNotFoundEvenIfItWasBeingWritten) {
  Store st(1 << 20, 1 << 19);
  EXPECT_TRUE(st.put("a", "old", 10));
  EXPECT_TRUE(st.put("b", "b", 10));
  GHCLI_CacheWrite * w = st.begin("a");
  ASSERT_NE(w, nullptr);
  st.s.remove(st.s.user, bytes("a"), 1);
  st.commit(w, "late");
  EXPECT_EQ(st.abouts("a"), "") << "[check: cache-store-late]";
  EXPECT_EQ(st.abouts("b"), "b;");
  w = st.begin("b");
  ASSERT_NE(w, nullptr);
  st.s.clear(st.s.user);
  st.commit(w, "late");
  EXPECT_EQ(st.abouts("b"), "") << "[check: cache-store-cleared]";
  EXPECT_EQ(st.held(), 0u);
}

TEST(CacheStore, ANewerOneTakesTheOldOnesPlaceAndWhatIsSaidCanChange) {
  Store st(1 << 20, 30000);
  EXPECT_TRUE(st.put("a", "one", 10));
  const uint64_t id = st.find("a").entries.at(0).id;
  EXPECT_TRUE(st.put("a", "two", 10, id));
  EXPECT_EQ(st.abouts("a"), "two;") << "[check: cache-store-instead]";
  const uint64_t now = st.find("a").entries.at(0).id;
  st.s.update(st.s.user, now, bytes("three, longer"), 13);
  EXPECT_EQ(st.abouts("a"), "three, longer;") << "[check: cache-store-update]";
  const std::string huge(40000, 'h');
  st.s.update(st.s.user, now, bytes(huge), huge.size());
  EXPECT_EQ(st.abouts("a"), "") << "[check: cache-store-update-large]";
  EXPECT_EQ(st.held(), 0u);
}

TEST(CacheStore, WithoutMemoryNothingIsLostTrackOf) {
  for (long at = 0; at < 8; at++) {
    Store st(1 << 20, 1 << 19);
    st.count.fail_at = static_cast<long>(st.count.allocations.load()) + at;
    if (st.put("a", "one", 100)) {
      (void)st.find("a");
      const Ask a = st.find("a");
      if (!a.entries.empty()) {
        (void)st.read(a.entries[0].id, 0, 10);
        st.s.update(st.s.user, a.entries[0].id, bytes("two"), 3);
      }
    }
    st.count.fail_at = -1;
  }
}

// ---- What is written about a response ----------------------------------------------------

namespace {

struct Written {
  uint8_t * data = nullptr;
  size_t len = 0;
  GHCLI_CacheRecord record{};
  Written() {
    record.status = 200;
    record.protocol = GHCLI_PROTOCOL_HTTP2;
    record.asked_at = 1000;
    record.got_at = 1001;
    EXPECT_EQ(ghttp_headers_create(nullptr, &record.fields), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_create(nullptr, &record.asked), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_add(record.fields, "Set-Cookie", "a=b"), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_add(record.fields, "ETag", ""), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_mark_sensitive(record.fields, 0), GHTTP_OK);
    EXPECT_EQ(ghttp_headers_add(record.asked, "accept", "text/plain"), GHTTP_OK);
    EXPECT_EQ(ghcli_cache_record_write(ghcli_allocator_default(), &record, &data, &len),
        GHCLI_OK);
  }
  ~Written() {
    gcu_allocator_free(ghcli_allocator_default(), data);
    ghcli_cache_record_clear(&record);
  }
  static GHCLI_Result read(const std::vector<uint8_t> & from) {
    GHCLI_CacheRecord r;
    const GHCLI_Result result =
        ghcli_cache_record_read(ghcli_allocator_default(), from.data(), from.size(), &r);
    if (result == GHCLI_OK) {
      ghcli_cache_record_clear(&r);
    }
    return result;
  }
};

} // namespace

TEST(CacheRecord, ComesBackAsItWasWritten) {
  const Written w;
  GHCLI_CacheRecord r;
  ASSERT_EQ(ghcli_cache_record_read(ghcli_allocator_default(), w.data, w.len, &r), GHCLI_OK);
  EXPECT_EQ(r.status, 200);
  EXPECT_EQ(r.protocol, GHCLI_PROTOCOL_HTTP2);
  EXPECT_EQ(r.asked_at, 1000);
  EXPECT_EQ(r.got_at, 1001);
  ASSERT_EQ(ghttp_headers_count(r.fields), 2u);
  EXPECT_NE(ghttp_headers_is_sensitive(r.fields, 0), 0) << "[check: cache-record-sensitive]";
  EXPECT_EQ(ghttp_headers_is_sensitive(r.fields, 1), 0);
  EXPECT_EQ(ghttp_headers_count(r.asked), 1u) << "[check: cache-record-asked]";
  ghcli_cache_record_clear(&r);
}

TEST(CacheRecord, WhatIsNotAsItWasWrittenIsRefused) {
  const Written w;
  const std::vector<uint8_t> good(w.data, w.data + w.len);
  for (size_t n = 0; n < good.size(); n++) {
    const std::vector<uint8_t> part(good.begin(), good.begin() + static_cast<long>(n));
    EXPECT_EQ(Written::read(part), GHCLI_ERR_INVALID) << n << " [check: cache-record-short]";
  }
  std::vector<uint8_t> more = good;
  more.push_back(0);
  EXPECT_EQ(Written::read(more), GHCLI_ERR_INVALID) << "[check: cache-record-more]";
  std::vector<uint8_t> version = good;
  version[0] = 2;
  EXPECT_EQ(Written::read(version), GHCLI_ERR_INVALID) << "[check: cache-record-version]";
  std::vector<uint8_t> status = good;
  status[1] = 100;
  status[2] = 0;
  EXPECT_EQ(Written::read(status), GHCLI_ERR_INVALID) << "[check: cache-record-status]";
  for (size_t i = 0; i < good.size(); i++) {
    for (const int with : {0x01, 0x80, 0xFF}) {
      std::vector<uint8_t> bad = good;
      bad[i] = static_cast<uint8_t>(bad[i] ^ with);
      const GHCLI_Result result = Written::read(bad);
      EXPECT_TRUE(result == GHCLI_OK || result == GHCLI_ERR_INVALID) << i;
    }
  }
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
