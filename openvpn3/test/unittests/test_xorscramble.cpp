//    StreamVPN XOR scramble port — unit tests
//
//    Verifies byte-for-byte compatibility with the OpenVPN 2.x XOR scramble
//    wire format. Known-answer vectors are hand-derived from the format's
//    definition (see xorscramble.hpp).
//
//    SPDX-License-Identifier: AGPL-3.0-only

#include "test_common.hpp"

#include <cstring>
#include <vector>

#include <openvpn/buffer/buffer.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/transport/xorscramble.hpp>

using namespace openvpn;

namespace {

BufferAllocated make_buf(const std::vector<std::uint8_t> &bytes)
{
    BufferAllocated buf(bytes.size() + 64, BufAllocFlags::CONSTRUCT_ZERO);
    buf.reset_size();
    for (auto b : bytes)
        buf.push_back(b);
    return buf;
}

std::vector<std::uint8_t> to_vec(const Buffer &buf)
{
    return std::vector<std::uint8_t>(buf.c_data(), buf.c_data() + buf.size());
}

XorScramble::Ptr parse_scramble(const std::string &directive)
{
    OptionList opt;
    opt.parse_from_config("scramble " + directive, nullptr);
    opt.update_map();
    return XorScramble::maybe_parse(opt);
}

} // namespace

// --- known-answer tests (hand-derived from the format definition) ----------

TEST(XorScramble, xormask_known_answer)
{
    // mask "ab" = {0x61, 0x62}: b[i] ^= mask[i % 2]
    auto xs = parse_scramble("xormask ab");
    ASSERT_TRUE(xs);
    auto buf = make_buf({0x00, 0x01, 0x02, 0x03});
    xs->transform_send(buf);
    EXPECT_EQ(to_vec(buf), (std::vector<std::uint8_t>{0x61, 0x63, 0x63, 0x61}));
}

TEST(XorScramble, xorptrpos_known_answer)
{
    // b[i] ^= (i+1)
    auto xs = parse_scramble("xorptrpos");
    ASSERT_TRUE(xs);
    auto buf = make_buf({0x00, 0x00, 0x00, 0x00, 0xFF});
    xs->transform_send(buf);
    EXPECT_EQ(to_vec(buf), (std::vector<std::uint8_t>{0x01, 0x02, 0x03, 0x04, 0xFF ^ 0x05}));
}

TEST(XorScramble, reverse_known_answer)
{
    // first byte kept, remainder reversed: 'abcde' -> 'aedcb'
    auto xs = parse_scramble("reverse");
    ASSERT_TRUE(xs);
    auto buf = make_buf({'a', 'b', 'c', 'd', 'e'});
    xs->transform_send(buf);
    EXPECT_EQ(to_vec(buf), (std::vector<std::uint8_t>{'a', 'e', 'd', 'c', 'b'}));
}

TEST(XorScramble, reverse_short_buffers_untouched)
{
    auto xs = parse_scramble("reverse");
    for (const auto &v : {std::vector<std::uint8_t>{}, std::vector<std::uint8_t>{0x42}, std::vector<std::uint8_t>{0x42, 0x43}})
    {
        auto buf = make_buf(v);
        xs->transform_send(buf);
        EXPECT_EQ(to_vec(buf), v);
    }
}

TEST(XorScramble, obfuscate_known_answer)
{
    // send order: xorptrpos, reverse, xorptrpos, mask   (2.x wire order)
    // input {0x10, 0x20, 0x30}, mask "k" (0x6B):
    //   ptrpos : {0x11, 0x22, 0x33}
    //   reverse: {0x11, 0x33, 0x22}
    //   ptrpos : {0x10, 0x31, 0x21}
    //   mask   : {0x7B, 0x5A, 0x4A}
    auto xs = parse_scramble("obfuscate k");
    ASSERT_TRUE(xs);
    auto buf = make_buf({0x10, 0x20, 0x30});
    xs->transform_send(buf);
    EXPECT_EQ(to_vec(buf), (std::vector<std::uint8_t>{0x7B, 0x5A, 0x4A}));
}

// --- round-trip tests (recv must invert send) --------------------------------

TEST(XorScramble, round_trip_all_modes)
{
    const std::vector<std::string> directives = {
        "xormask secretvpn",
        "xorptrpos",
        "reverse",
        "obfuscate secretvpn"};

    std::vector<std::uint8_t> payload(257);
    for (size_t i = 0; i < payload.size(); ++i)
        payload[i] = static_cast<std::uint8_t>((i * 7 + 13) & 0xFF);

    for (const auto &d : directives)
    {
        auto xs = parse_scramble(d);
        ASSERT_TRUE(xs) << d;
        auto buf = make_buf(payload);
        xs->transform_send(buf);
        if (d != "xormask secretvpn" || true) // mask of len>0 always changes payload pattern above
            EXPECT_NE(to_vec(buf), payload) << d << " (transform should alter payload)";
        xs->transform_recv(buf);
        EXPECT_EQ(to_vec(buf), payload) << d << " (recv must invert send)";
    }
}

// --- option parsing ----------------------------------------------------------

TEST(XorScramble, parse_no_directive_returns_null)
{
    OptionList opt;
    opt.parse_from_config("verb 3", nullptr);
    opt.update_map();
    EXPECT_FALSE(XorScramble::maybe_parse(opt));
}

TEST(XorScramble, parse_bare_key_means_xormask)
{
    // 2.x-compatible: unrecognized single arg => xormask with that key
    auto xs = parse_scramble("mysecret");
    ASSERT_TRUE(xs);
    EXPECT_EQ(xs->method_value(), XorScramble::XORMASK);
}

TEST(XorScramble, parse_methods)
{
    EXPECT_EQ(parse_scramble("xormask k")->method_value(), XorScramble::XORMASK);
    EXPECT_EQ(parse_scramble("xorptrpos")->method_value(), XorScramble::XORPTRPOS);
    EXPECT_EQ(parse_scramble("reverse")->method_value(), XorScramble::REVERSE);
    EXPECT_EQ(parse_scramble("obfuscate k")->method_value(), XorScramble::OBFUSCATE);
}
