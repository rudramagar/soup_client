#ifndef OUCH_STATS_H
#define OUCH_STATS_H

#include "config.h"

#include <array>
#include <bitset>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_set>
#include <vector>

class OuchStats {
public:
    explicit OuchStats(const AppConfig& cfg);

    void start_rows(uint64_t last_sequence);
    void on_sent(uint8_t message_type);
    void on_reply(const uint8_t* payload, uint16_t length);
    void report_due();
    void finish();
    void print_matrix() const;

private:
    using Clock = std::chrono::steady_clock;

    static constexpr std::size_t BYTE_VALUES = 256;
    static constexpr std::size_t UNAVAILABLE_REASON = 2 * BYTE_VALUES;

    enum OrderType { Other, New, Amend, Cancel };
    enum class ReplyType { None, Ack, Reject, Trade, TradingDayStart };

    struct ReplyMessage {
        ReplyType type = ReplyType::None;
        uint32_t length = 0;
        const FieldSpec* field = nullptr;
        uint8_t field_value = 0;
    };

    struct Counts {
        std::array<uint64_t, Cancel + 1> sent_by_type{};
        uint64_t acknowledged = 0;
        uint64_t rejected = 0;
        uint64_t trades = 0;
    };

    void report_due(Clock::time_point now);
    void print_row(Clock::time_point end);
    static uint64_t total_sent(const Counts& counts);
    static std::string reason_code(std::size_t key);

    std::array<OrderType, BYTE_VALUES> order_types_{};
    std::array<ReplyMessage, BYTE_VALUES> reply_messages_{};
    Counts counts_;
    Counts reported_;
    std::bitset<UNAVAILABLE_REASON + 1> seen_reasons_;
    std::vector<std::size_t> reason_keys_;
    std::unordered_set<uint64_t> seen_matches_;
    Clock::time_point start_;
    std::chrono::system_clock::time_point wall_start_;
    Clock::time_point next_report_;
    uint64_t last_sequence_ = 0;
    unsigned rows_since_header_ = 0;
    bool show_rows_ = false;
    bool sequence_advanced_ = false;
};

#endif
