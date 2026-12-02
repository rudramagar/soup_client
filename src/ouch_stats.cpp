#include "ouch_stats.h"
#include "soup_session.h"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <numeric>

static constexpr unsigned ROWS_PER_HEADER = 20;

struct StatsColumn {
    const char* heading;
    int width;
    bool left_aligned = false;
};

static constexpr std::array<StatsColumn, 10> STATS_COLUMNS{{
    {"date-time", 19, true},
    {"seqnumber", 12},
    {"sent", 10},
    {"ack", 8},
    {"rejects", 10},
    {"reason", 6, true},
    {"new", 8, true},
    {"amend", 8, true},
    {"cancel", 8, true},
    {"trade", 8},
}};

static void print_cell(const StatsColumn& column, const char* value) {
    const int width = column.left_aligned ? -column.width : column.width;
    std::printf("%*s", width, value);
}

static void print_header() {
    std::string border = "+";
    for (const auto& column : STATS_COLUMNS) {
        border.append(column.width + 2, '-');
        border += '+';
    }

    std::puts(border.c_str());
    for (const auto& column : STATS_COLUMNS) {
        std::fputs("| ", stdout);
        print_cell(column, column.heading);
        std::putchar(' ');
    }
    std::puts("|");
    std::puts(border.c_str());
}

static std::string format_jst(std::chrono::system_clock::time_point time) {
    const auto jst = std::chrono::time_point_cast<std::chrono::seconds>(time + std::chrono::hours(9));
    const std::time_t seconds = std::chrono::system_clock::to_time_t(jst);
    std::tm date_time{};
    char text[20];
    if (::gmtime_r(&seconds, &date_time) &&
        std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S", &date_time)) {
        return text;
    }
    return "n/a";
}

static const FieldSpec* find_byte_field(const MsgSpec& message, const std::string& name) {
    const auto field = std::find_if(message.fields.begin(), message.fields.end(),
        [&name](const FieldSpec& spec) {
            return spec.name == name && spec.size == 1 &&
                   (spec.type == FIELD_CHAR || spec.type == FIELD_UINT8);
        });
    return field != message.fields.end() ? &*field : nullptr;
}

OuchStats::OuchStats(const AppConfig& cfg, uint64_t last_sequence)
    : last_sequence_(last_sequence) {
    for (const auto& [type, message] : cfg.inbound_specs) {
        auto& order = order_types_[static_cast<unsigned char>(type)];
        if (message.name == "EnterOrder") order = New;
        else if (message.name == "ReplaceOrder") order = Amend;
        else if (message.name == "CancelOrder") order = Cancel;
    }

    for (const auto& [type, message] : cfg.outbound_specs) {
        auto& reply = reply_messages_[static_cast<unsigned char>(type)];
        if (message.order_reject) {
            reply = {ReplyType::Reject, message.total_length,
                     find_byte_field(message, message.order_reject->reason_field)};
        } else if (message.order_ack) {
            const auto* field = find_byte_field(message, message.order_ack->field);
            if (field && field->type == FIELD_CHAR) {
                reply = {ReplyType::Ack, message.total_length, field, message.order_ack->value};
            }
        } else if (message.name == "OrderAccepted" || message.name == "OrderReplaced") {
            reply = {ReplyType::Ack, message.total_length};
        } else if (message.name == "OrderExecuted") {
            const auto match = std::find_if(message.fields.begin(), message.fields.end(),
                [](const FieldSpec& field) {
                    return field.name == "MatchNumber" && field.type == FIELD_UINT64 &&
                           field.size == sizeof(uint64_t);
                });
            if (match != message.fields.end()) {
                reply = {ReplyType::Trade, message.total_length, &*match};
            }
        } else if (message.trading_day_start) {
            const auto* field = find_byte_field(message, message.trading_day_start->field);
            if (field && field->type == FIELD_CHAR) {
                reply = {ReplyType::TradingDayStart, message.total_length,
                         field, message.trading_day_start->value};
            }
        }
    }

    reason_keys_.reserve(seen_reasons_.size());
    print_header();
    std::fflush(stdout);
    start_ = Clock::now();
    wall_start_ = std::chrono::system_clock::now();
    next_report_ = start_ + std::chrono::seconds(1);
}

void OuchStats::on_sent(uint8_t message_type) {
    report_due();
    ++sent_by_type_[order_types_[message_type]];
}

void OuchStats::on_reply(const uint8_t* payload, uint16_t length) {
    report_due();
    ++last_sequence_;
    sequence_advanced_ = true;
    if (length == 0) return;

    const auto& reply = reply_messages_[payload[0]];
    if (reply.type == ReplyType::None || length < reply.length) return;
    if (reply.type == ReplyType::Ack) {
        if (!reply.field || payload[reply.field->offset] == reply.field_value) ++acknowledged_;
        return;
    }
    if (reply.type == ReplyType::Trade) {
        const uint64_t match = read_u64_be(payload + reply.field->offset);
        if (seen_matches_.insert(match).second) ++trades_;
        return;
    }
    if (reply.type == ReplyType::TradingDayStart) {
        if (payload[reply.field->offset] == reply.field_value) seen_matches_.clear();
        return;
    }

    ++rejected_;
    std::size_t key = UNAVAILABLE_REASON;
    if (reply.field) {
        const auto code = payload[reply.field->offset];
        if (reply.field->type == FIELD_UINT8) {
            // A decimal digit has the same display as its ASCII counterpart.
            key = code < 10 ? '0' + code : BYTE_VALUES + code;
        } else {
            key = code;
        }
    }

    if (!seen_reasons_[key]) {
        seen_reasons_.set(key);
        reason_keys_.push_back(key);
    }
}

void OuchStats::report_due() {
    report_due(Clock::now());
}

void OuchStats::report_due(Clock::time_point now) {
    while (now >= next_report_) {
        print_row(next_report_);
        next_report_ += std::chrono::seconds(1);
    }
}

void OuchStats::finish() {
    const auto now = Clock::now();
    report_due(now);
    if (total_sent() || sequence_advanced_) print_row(now);
}

uint64_t OuchStats::total_sent() const {
    return std::accumulate(sent_by_type_.begin(), sent_by_type_.end(), uint64_t{0});
}

std::string OuchStats::reason_code(std::size_t key) {
    if (key == UNAVAILABLE_REASON) return "unavailable";
    if (key >= BYTE_VALUES) return std::to_string(key - BYTE_VALUES);
    if (key >= 0x21 && key <= 0x7E) return std::string(1, static_cast<char>(key));

    char hex[5];
    std::snprintf(hex, sizeof(hex), "0x%02X", static_cast<unsigned>(key));
    return hex;
}

void OuchStats::print_row(Clock::time_point end) {
    if (rows_since_header_ == ROWS_PER_HEADER) {
        print_header();
        rows_since_header_ = 0;
    }

    std::string reasons;
    for (const auto key : reason_keys_) {
        if (!reasons.empty()) reasons += ", ";
        reasons += reason_code(key);
    }
    if (reasons.empty()) reasons = "none";

    const auto wall_elapsed = std::chrono::duration_cast<std::chrono::system_clock::duration>(end - start_);
    const std::array<std::string, STATS_COLUMNS.size()> values{{
        format_jst(wall_start_ + wall_elapsed),
        std::to_string(last_sequence_),
        std::to_string(total_sent()),
        std::to_string(acknowledged_),
        std::to_string(rejected_),
        reasons,
        std::to_string(sent_by_type_[New]),
        std::to_string(sent_by_type_[Amend]),
        std::to_string(sent_by_type_[Cancel]),
        std::to_string(trades_),
    }};
    for (std::size_t i = 0; i < values.size(); ++i) {
        std::fputs(i == 0 ? "  " : "   ", stdout);
        print_cell(STATS_COLUMNS[i], values[i].c_str());
    }
    std::putchar('\n');
    std::fflush(stdout);

    ++rows_since_header_;
    sent_by_type_.fill(0);
    acknowledged_ = 0;
    rejected_ = 0;
    trades_ = 0;
    sequence_advanced_ = false;
    seen_reasons_.reset();
    reason_keys_.clear();
}
