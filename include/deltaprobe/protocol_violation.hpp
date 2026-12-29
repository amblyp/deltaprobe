//  Copyright (c) 2026 Jun Wu Wang
//
//  SPDX-License-Identifier: BSL-1.0
//  Distributed under the Boost Software License, Version 1.0. (See accompanying
//  file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)

#pragma once

#include <deltaprobe/violation_handler.hpp>

#include <array>
#include <cstddef>
#include <cstdio>
#include <source_location>
#include <string_view>

namespace deltaprobe {

    struct protocol_violation
    {
        std::string_view protocol;
        std::string_view state;
        std::string_view event;
        std::string_view detail;
        std::source_location location;
    };

    inline int format_violation(protocol_violation const& info, char* buf,
        std::size_t const size) noexcept
    {
        if (!info.detail.empty())
        {
            return std::snprintf(buf, size,
                "%.*s: invalid transition (%.*s, %.*s): %.*s",
                static_cast<int>(info.protocol.size()), info.protocol.data(),
                static_cast<int>(info.state.size()), info.state.data(),
                static_cast<int>(info.event.size()), info.event.data(),
                static_cast<int>(info.detail.size()), info.detail.data());
        }
        return std::snprintf(buf, size, "%.*s: invalid transition (%.*s, %.*s)",
            static_cast<int>(info.protocol.size()), info.protocol.data(),
            static_cast<int>(info.state.size()), info.state.data(),
            static_cast<int>(info.event.size()), info.event.data());
    }

    inline void report_protocol_violation(protocol_violation const& info)
    {
        std::array<char, 256> cond{};
        format_violation(info, cond.data(), cond.size());
        invoke_contract_violation_handler(detail::construct_contract_violation(
            detection_mode::predicate_false, cond.data(), info.location));
    }
}    // namespace deltaprobe
