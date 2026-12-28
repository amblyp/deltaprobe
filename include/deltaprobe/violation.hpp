//  Copyright (c) 2026 Jun Wu Wang
//
//  SPDX-License-Identifier: BSL-1.0
//  Distributed under the Boost Software License, Version 1.0. (See accompanying
//  file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <source_location>
#include <string_view>

namespace deltaprobe {

    struct violation_info
    {
        std::string_view protocol;
        std::string_view state;
        std::string_view event;
        std::string_view detail;
        std::source_location location;

        [[nodiscard]] char const* comment() const noexcept;
    };

    using violation_handler_t = void (*)(violation_info const&);

    inline int format_violation(
        violation_info const& info, char* buf, std::size_t size) noexcept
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

    inline char const* violation_info::comment() const noexcept
    {
        thread_local std::array<char, 512> buf{};
        int const n{std::snprintf(buf.data(), buf.size(),
            "%s:%u (%s): ", location.file_name(),
            static_cast<unsigned>(location.line()), location.function_name())};
        if (n > 0 && static_cast<std::size_t>(n) < buf.size())
        {
            format_violation(*this, buf.data() + n,
                buf.size() - static_cast<std::size_t>(n));
        }
        return buf.data();
    }

    namespace detail {

        [[noreturn]] inline void default_violation_handler(
            violation_info const& info)
        {
            std::fprintf(stderr, "%s\n", info.comment());
            std::abort();
        }

        inline std::atomic<violation_handler_t>&
        violation_handler_slot() noexcept
        {
            static std::atomic<violation_handler_t> handler{
                &default_violation_handler};
            return handler;
        }
    }    // namespace detail

    inline violation_handler_t set_violation_handler(
        violation_handler_t const h) noexcept
    {
        auto const next{h ? h : &detail::default_violation_handler};
        return detail::violation_handler_slot().exchange(
            next, std::memory_order_acq_rel);
    }

    inline violation_handler_t get_violation_handler() noexcept
    {
        return detail::violation_handler_slot().load(std::memory_order_acquire);
    }

    inline void invoke_violation_handler(violation_info const& info)
    {
        get_violation_handler()(info);
    }

    class scoped_violation_handler
    {
    public:
        explicit scoped_violation_handler(violation_handler_t const h) noexcept
          : prev_{set_violation_handler(h)}
        {
        }

        ~scoped_violation_handler() noexcept
        {
            set_violation_handler(prev_);
        }

        scoped_violation_handler(scoped_violation_handler const&) = delete;
        scoped_violation_handler& operator=(
            scoped_violation_handler const&) = delete;

    private:
        violation_handler_t prev_;
    };

}    // namespace deltaprobe
