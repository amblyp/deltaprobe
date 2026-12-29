//  Copyright (c) 2026 Jun Wu Wang
//
//  SPDX-License-Identifier: BSL-1.0
//  Distributed under the Boost Software License, Version 1.0. (See accompanying
//  file LICENSE_1_0.txt or copy at http://www.boost.org/LICENSE_1_0.txt)

#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <source_location>

namespace deltaprobe {
    enum class detection_mode : std::uint8_t
    {
        unknown = 0,
        predicate_false = 1,
        evaluation_exception = 2
    };

    struct contract_violation;

    namespace detail {
        inline contract_violation construct_contract_violation(
            detection_mode const mode, char const* condition,
            std::source_location const& location =
                std::source_location::current()) noexcept;
    }    // namespace detail

    struct contract_violation
    {
        contract_violation() = default;
        ~contract_violation() = default;

        contract_violation(contract_violation const&) = delete;
        contract_violation& operator=(contract_violation const&) = delete;

        [[nodiscard]] deltaprobe::detection_mode detection_mode() const noexcept
        {
            return mode_;
        }

        [[nodiscard]] char const* condition() const noexcept
        {
            return condition_;
        }

        [[nodiscard]] std::source_location location() const noexcept
        {
            return location_;
        }

        [[nodiscard]] char const* comment() const noexcept
        {
            auto const* mode_str{"unknown"};
            switch (mode_)
            {
            case deltaprobe::detection_mode::predicate_false:
                mode_str = "predicate_false";
                break;
            case deltaprobe::detection_mode::evaluation_exception:
                mode_str = "evaluation_exception";
                break;
            case deltaprobe::detection_mode::unknown:
                break;
            }

            thread_local std::array<char, 512> buf{};
            std::snprintf(buf.data(), buf.size(),
                "%s(%u): %s: Contract assertion '%s' violated, semantic: "
                "enforce, detection mode: %s.\n",
                location_.file_name(), static_cast<unsigned>(location_.line()),
                location_.function_name(), condition_ ? condition_ : "",
                mode_str);
            return buf.data();
        }

    private:
        friend contract_violation detail::construct_contract_violation(
            deltaprobe::detection_mode const mode, char const* condition,
            std::source_location const& location) noexcept;

        contract_violation(deltaprobe::detection_mode const mode,
            char const* condition,
            std::source_location const& location) noexcept
          : mode_{mode}
          , condition_{condition}
          , location_{location}
        {
        }

        deltaprobe::detection_mode mode_{deltaprobe::detection_mode::unknown};
        char const* condition_{nullptr};
        std::source_location location_{};
    };

    using violation_handler_t = void (*)(contract_violation const&);

    namespace detail {

        inline contract_violation construct_contract_violation(
            deltaprobe::detection_mode const mode, char const* condition,
            std::source_location const& location) noexcept
        {
            return {mode, condition, location};
        }

        [[noreturn]] inline void default_violation_handler(
            contract_violation const& info)
        {
            std::fprintf(stderr, "%s", info.comment());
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

    inline void invoke_contract_violation_handler(
        contract_violation const& info)
    {
        get_violation_handler()(info);
    }
}    // namespace deltaprobe
