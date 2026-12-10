/**
 * @file
 *
 * The version the library reports.
 *
 * Copyright 2026 by Corey Pennycuff
 */

#include <gtest/gtest.h>

#include <ghoti.io/http-client/http-client.h>

#include <string>

TEST(Version, LinkedLibraryMatchesTheHeaders) {
  EXPECT_STREQ(ghcli_version_string(), GHCLI_VERSION_STRING);
  EXPECT_EQ(ghcli_version_number(), GHCLI_VERSION_NUMBER);
}

TEST(Version, NumberPacksOneBytePerComponent) {
  EXPECT_EQ(GHCLI_MAKE_VERSION(1, 2, 3), 0x010203u);
  EXPECT_EQ(ghcli_version_number(),
      GHCLI_MAKE_VERSION(GHCLI_VERSION_MAJOR, GHCLI_VERSION_MINOR,
          GHCLI_VERSION_PATCH));
}

TEST(Version, StringBeginsWithTheNumericComponents) {
  const std::string numbers = std::to_string(GHCLI_VERSION_MAJOR) + "." +
      std::to_string(GHCLI_VERSION_MINOR) + "." +
      std::to_string(GHCLI_VERSION_PATCH);
  EXPECT_EQ(std::string(ghcli_version_string()).rfind(numbers, 0), 0u);
}

int main(int argc, char ** argv) {
  ::testing::InitGoogleTest(&argc, argv);
  return RUN_ALL_TESTS();
}
