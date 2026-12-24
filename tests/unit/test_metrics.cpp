/* @@@LICENSE
*
*      Copyright (c) 2026 Herman van Hazendonk <github.com@herrie.org>
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*
* LICENSE@@@ */

// The passcode's metrics: measured, kept beside the hash, learned at the
// first match of a passcode set before, and reported by getPasscodeMetrics
// alone - not by getDeviceLockMode, which more clients may ask.

#include "fixture.h"

#include <string>

namespace {

json_object* metricsReply()
{
    Reply r = callAuth("getPasscodeMetrics", "{}", "com.webos.service.auth");
    return json_tokener_parse(r.raw.c_str());
}

// The metric key of getPasscodeMetrics' passcodeMetrics, or -1 without one.
int64_t reported(const char* key)
{
    json_object* root = metricsReply();
    int64_t out = -1;
    json_object* m = nullptr;
    json_object* v = nullptr;
    if (root && json_object_object_get_ex(root, "passcodeMetrics", &m)
            && json_object_object_get_ex(m, key, &v))
        out = json_object_get_int64(v);
    json_object_put(root);
    return out;
}

bool storedHasMetrics(const std::string& file)
{
    json_object* o = json_object_from_file(file.c_str());
    bool has = o && json_object_object_get_ex(o, "metrics", nullptr);
    json_object_put(o);
    return has;
}

} // namespace

TEST(Metrics, MeasuresClassesAndRuns)
{
    Security::PasscodeMetrics m = Security::measure("password", "Ab1!xyz9");
    EXPECT_TRUE(m.known);
    EXPECT_EQ(m.length, 8u);
    EXPECT_EQ(m.upper, 1u);
    EXPECT_EQ(m.lower, 4u);
    EXPECT_EQ(m.digits, 2u);
    EXPECT_EQ(m.symbols, 1u);
    EXPECT_EQ(m.maxSequence, 3u);   // xyz

    EXPECT_EQ(Security::measure("pin", "7351").maxSequence, 1u);
    EXPECT_EQ(Security::measure("pin", "1122").maxSequence, 2u);
    EXPECT_EQ(Security::measure("pin", "43217").maxSequence, 4u);
    EXPECT_EQ(Security::measure("pin", "1357").maxSequence, 1u);
    // A run does not cross from digits to letters, nor change direction.
    EXPECT_EQ(Security::measure("password", "89:;").maxSequence, 2u);
    EXPECT_EQ(Security::measure("pin", "1210").maxSequence, 2u);
}

TEST(Metrics, PatternIsItsDots)
{
    Security::PasscodeMetrics m = Security::measure("pattern", "0-1-2-5-8");
    EXPECT_TRUE(m.known);
    EXPECT_EQ(m.length, 5u);
    EXPECT_EQ(m.digits, 0u);
    EXPECT_FALSE(Security::measure("pattern", "").known);
}

TEST_F(AuthTest, MetricsKeptAndReported)
{
    start();
    boot();
    ASSERT_TRUE(setPasscode("pin", "735190").returnValue);
    EXPECT_TRUE(storedHasMetrics(path(".passcode")));
    EXPECT_EQ(reported("length"), 6);
    EXPECT_EQ(reported("digits"), 6);
    EXPECT_EQ(readFile(path(".passcode")).find("735190"), std::string::npos);

    restart();
    boot();
    EXPECT_EQ(reported("length"), 6);
}

TEST_F(AuthTest, OnlyGetPasscodeMetricsTellsThem)
{
    start();
    boot();
    ASSERT_TRUE(setPasscode("pin", "735190").returnValue);
    EXPECT_EQ(reported("length"), 6);
    for (const char* service : { "com.webos.service.auth", "com.palm.systemmanager" }) {
        Reply r = callAuth("getDeviceLockMode", "{}", service);
        EXPECT_TRUE(r.returnValue) << service;
        EXPECT_EQ(r.raw.find("passcodeMetrics"), std::string::npos) << service;
        EXPECT_EQ(r.raw.find("\"length\""), std::string::npos) << service;
    }
    // Not on the legacy name.
    EXPECT_FALSE(fakebus::callMethod("com.palm.systemmanager", "/", "getPasscodeMetrics", "{}").found);
}

TEST_F(AuthTest, NoMetricsWithoutAPasscode)
{
    start();
    boot();
    EXPECT_EQ(reported("length"), -1);
    ASSERT_TRUE(setPasscode("pin", "7351").returnValue);
    ASSERT_TRUE(setPasscode("none", "").returnValue);
    EXPECT_EQ(reported("length"), -1);
}

TEST_F(AuthTest, MetricsLearnedAtTheFirstMatch)
{
    // A version 2 file from before metrics were kept.
    start();
    boot();
    ASSERT_TRUE(setPasscode("password", "Tulip7x").returnValue);
    stop();
    json_object* o = json_object_from_file(path(".passcode").c_str());
    ASSERT_TRUE(o);
    json_object_object_del(o, "metrics");
    ASSERT_EQ(json_object_to_file_ext(path(".passcode").c_str(), o, JSON_C_TO_STRING_PLAIN), 0);
    json_object_put(o);

    start();
    boot();
    EXPECT_EQ(reported("length"), -1);

    EXPECT_FALSE(matchPasscode("Tulip7y").returnValue);
    EXPECT_EQ(reported("length"), -1);
    EXPECT_FALSE(storedHasMetrics(path(".passcode")));

    fakebus::clearRecords();
    EXPECT_TRUE(matchPasscode("Tulip7x").returnValue);
    EXPECT_EQ(reported("length"), 7);
    EXPECT_EQ(reported("upper"), 1);
    EXPECT_TRUE(storedHasMetrics(path(".passcode")));
    // getDeviceLockMode subscribers hear of it, to ask again.
    bool posted = false;
    for (const auto& p : fakebus::posts())
        if (p.method == "getDeviceLockMode")
            posted = true;
    EXPECT_TRUE(posted);
    // And the hash still matches.
    EXPECT_TRUE(matchPasscode("Tulip7x").returnValue);
}

TEST_F(AuthTest, MetricsLearnedFromAnOldFormatPasscode)
{
    writeLegacyPasscode(dir, "pin", "2580");
    rememberPasscode("2580");
    start();
    boot();
    EXPECT_EQ(reported("length"), -1);
    EXPECT_TRUE(matchPasscode("2580").returnValue);
    EXPECT_EQ(reported("length"), 4);
    EXPECT_TRUE(matchPasscode("2580").returnValue);
}

TEST_F(AuthTest, BrokenMetricsAreUnknown)
{
    start();
    boot();
    ASSERT_TRUE(setPasscode("pin", "735190").returnValue);
    stop();
    json_object* o = json_object_from_file(path(".passcode").c_str());
    ASSERT_TRUE(o);
    json_object* m = nullptr;
    ASSERT_TRUE(json_object_object_get_ex(o, "metrics", &m));
    json_object_object_add(m, "digits", json_object_new_int(-3));
    ASSERT_EQ(json_object_to_file_ext(path(".passcode").c_str(), o, JSON_C_TO_STRING_PLAIN), 0);
    json_object_put(o);
    start();
    boot();
    EXPECT_EQ(reported("length"), -1);
}
