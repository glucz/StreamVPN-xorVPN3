//    StreamVPN XOR scramble port for OpenVPN 3
//
//    Original clean-room implementation, for the OpenVPN 3 transport layer,
//    of the XOR "scramble" obfuscation wire format used by OpenVPN 2.x
//    servers. Written from the format's behavioural description; on the wire
//    it is byte-for-byte compatible with such servers:
//
//      scramble xormask <str>   b[i] ^= str[i % len]
//      scramble xorptrpos       b[i] ^= (i+1)
//      scramble reverse         first byte kept, remainder reversed
//      scramble obfuscate <str> send: ptrpos, reverse, ptrpos, mask
//                               recv: mask, ptrpos, reverse, ptrpos
//
//    The transform applies per OpenVPN packet: the whole datagram on UDP; on
//    TCP the de-framed packet only (the 2-byte length prefix stays plaintext),
//    matching where OpenVPN 2.x scramble servers apply it.
//
//    NOTE: scramble is incompatible with kernel data-channel offload (DCO);
//    cliopt.hpp disables DCO when scramble is active.
//
//    SPDX-License-Identifier: AGPL-3.0-only

#ifndef OPENVPN_TRANSPORT_XORSCRAMBLE_H
#define OPENVPN_TRANSPORT_XORSCRAMBLE_H

#include <algorithm>
#include <string>

#include <openvpn/common/rc.hpp>
#include <openvpn/common/exception.hpp>
#include <openvpn/buffer/buffer.hpp>
#include <openvpn/common/options.hpp>

namespace openvpn {

class XorScramble : public RC<thread_unsafe_refcount>
{
  public:
    using Ptr = RCPtr<XorScramble>;

    OPENVPN_EXCEPTION(xor_scramble_error);

    enum Method
    {
        NONE = 0,
        XORMASK = 1,
        XORPTRPOS = 2,
        REVERSE = 3,
        OBFUSCATE = 4,
    };

    XorScramble(const Method method_arg, std::string mask_arg)
        : method(method_arg), mask(std::move(mask_arg))
    {
    }

    // Parse "scramble ..." from the profile's option list.
    // Returns nullptr if no scramble directive is present.
    // Accessing the option marks it as touched, so cliopt's
    // unused-options check will not flag it.
    static Ptr maybe_parse(const OptionList &opt)
    {
        const Option *o = opt.get_ptr("scramble");
        if (!o)
            return Ptr();
        o->touch();
        const std::string &kw = o->get(1, 256);
        if (kw == "xormask")
            return Ptr(new XorScramble(XORMASK, o->get(2, 256)));
        if (kw == "xorptrpos")
            return Ptr(new XorScramble(XORPTRPOS, ""));
        if (kw == "reverse")
            return Ptr(new XorScramble(REVERSE, ""));
        if (kw == "obfuscate")
            return Ptr(new XorScramble(OBFUSCATE, o->get(2, 256)));
        // 2.x-compatible: a single unrecognized argument means xormask with that key
        if (o->size() == 2)
            return Ptr(new XorScramble(XORMASK, kw));
        throw xor_scramble_error("unrecognized scramble method");
    }

    void transform_send(Buffer &buf) const
    {
        switch (method)
        {
        case NONE:
            break;
        case XORMASK:
            buffer_mask(buf);
            break;
        case XORPTRPOS:
            buffer_xorptrpos(buf);
            break;
        case REVERSE:
            buffer_reverse(buf);
            break;
        case OBFUSCATE:
            buffer_xorptrpos(buf);
            buffer_reverse(buf);
            buffer_xorptrpos(buf);
            buffer_mask(buf);
            break;
        }
    }

    void transform_recv(Buffer &buf) const
    {
        switch (method)
        {
        case NONE:
            break;
        case XORMASK:
            buffer_mask(buf);
            break;
        case XORPTRPOS:
            buffer_xorptrpos(buf);
            break;
        case REVERSE:
            buffer_reverse(buf);
            break;
        case OBFUSCATE:
            buffer_mask(buf);
            buffer_xorptrpos(buf);
            buffer_reverse(buf);
            buffer_xorptrpos(buf);
            break;
        }
    }

    Method method_value() const
    {
        return method;
    }

  private:
    // b[i] ^= mask[i % masklen]
    void buffer_mask(Buffer &buf) const
    {
        const size_t masklen = mask.size();
        if (masklen > 0)
        {
            std::uint8_t *b = buf.data();
            const size_t len = buf.size();
            for (size_t i = 0; i < len; ++i)
                b[i] ^= static_cast<std::uint8_t>(mask[i % masklen]);
        }
    }

    // b[i] ^= (i+1)
    static void buffer_xorptrpos(Buffer &buf)
    {
        std::uint8_t *b = buf.data();
        const size_t len = buf.size();
        for (size_t i = 0; i < len; ++i)
            b[i] ^= static_cast<std::uint8_t>(i + 1);
    }

    // keep first byte, reverse the remainder: 'abcde' -> 'aedcb'
    static void buffer_reverse(Buffer &buf)
    {
        if (buf.size() > 2)
            std::reverse(buf.data() + 1, buf.data() + buf.size());
    }

    Method method;
    std::string mask;
};

} // namespace openvpn

#endif // OPENVPN_TRANSPORT_XORSCRAMBLE_H
