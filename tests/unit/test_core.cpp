/**
 * @file
 *
 * Result strings.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <set>
#include <string>

TEST(ResultString, EveryResultHasItsOwnDescription) {
  std::set<std::string> seen;
  const std::string unknown = ghcli_result_string(GHCLI_RESULT_COUNT);
  for (int i = GHCLI_OK; i < GHCLI_RESULT_COUNT; i++) {
    const char * text = ghcli_result_string((GHCLI_Result)i);
    ASSERT_NE(text, nullptr) << i;
    EXPECT_STRNE(text, "") << i;
    EXPECT_NE(text, unknown) << i;
    EXPECT_TRUE(seen.insert(text).second) << i << " repeats " << text;
  }
}

TEST(ResultString, ValuesOutsideTheEnumAreDescribedAsUnknown) {
  EXPECT_STREQ(
      ghcli_result_string(GHCLI_RESULT_COUNT), "Unknown error");
  EXPECT_STREQ(
      ghcli_result_string((GHCLI_Result)(GHCLI_RESULT_COUNT + 1)),
      "Unknown error");
}

TEST(ResultString, SuccessIsZero) {
  EXPECT_EQ(GHCLI_OK, 0);
}

// The vocabulary is the one every Ghoti.io library shares, in the same order,
// so that a value means the same thing whichever library returned it.
TEST(Result, VocabularyIsTheSuitesInItsOrder) {
  EXPECT_EQ(GHCLI_ERR_IO, 1);
  EXPECT_EQ(GHCLI_ERR_FORMAT, 2);
  EXPECT_EQ(GHCLI_ERR_UNSUPPORTED, 3);
  EXPECT_EQ(GHCLI_ERR_LIMIT, 4);
  EXPECT_EQ(GHCLI_ERR_CORRUPT, 5);
  EXPECT_EQ(GHCLI_ERR_OOM, 6);
  EXPECT_EQ(GHCLI_ERR_INVALID, 7);
  EXPECT_EQ(GHCLI_ERR_INTERNAL, 8);
  EXPECT_EQ(GHCLI_RESULT_COUNT, 10);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
