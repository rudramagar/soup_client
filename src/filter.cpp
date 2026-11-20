
#include "filter.h"
#include "soup_session.h"

#include <cstring>
#include <string>

Filter::Filter()
    : has_type_filter(false),
      has_security_filter(false),
      has_order_number_filter(false) {
    std::memset(type_allowed, 0, sizeof(type_allowed));
}

void Filter::add_type(char type) {
    has_type_filter = true;
    type_allowed[(unsigned char)type] = true;
}

void Filter::add_security(const std::string& code) {
    has_security_filter = true;
    securities.push_back(code);
}

void Filter::add_order_number(uint64_t num) {
    has_order_number_filter = true;
    order_numbers.push_back(num);
}

static const FieldSpec* find_field(const MsgSpec* spec,
                                   const char* first,
                                   const char* second = nullptr) {
    if (!spec) return nullptr;

    for (const FieldSpec& field : spec->fields) {
        if (field.name == first || (second && field.name == second)) {
            return &field;
        }
    }
    return nullptr;
}

static bool matches_security(const uint8_t* msg, uint16_t msg_len,
                             const FieldSpec& field,
                             const std::vector<std::string>& securities) {
    if (field.offset + field.size > msg_len) return false;

    std::string security;
    const uint8_t* data = msg + field.offset;

    if (field.type == FIELD_UINT32 && field.size == 4) {
        security = std::to_string(read_u32_be(data));
    } else if (field.type == FIELD_UINT64 && field.size == 8) {
        security = std::to_string(read_u64_be(data));
    } else if (field.type == FIELD_STRING) {
        security.assign(reinterpret_cast<const char*>(data), field.size);
        const size_t end = security.find_last_not_of(' ');
        security = end == std::string::npos ? "" : security.substr(0, end + 1);
    } else {
        return false;
    }

    for (const std::string& value : securities) {
        if (security == value) return true;
    }
    return false;
}

bool Filter::passes(const uint8_t* msg, uint16_t msg_len,
                    const AppConfig& cfg) const {
    if (!msg || msg_len == 0) return false;

    const unsigned char type = msg[0];
    if (has_type_filter && !type_allowed[type]) return false;

    const MsgSpec* spec = cfg.outbound_spec_by_type[type];

    if (has_security_filter) {
        const FieldSpec* field = find_field(spec, "SecurityId", "OrderbookId");

        // Keep system messages that have no security identifier.
        if (field && !matches_security(msg, msg_len, *field, securities)) {
            return false;
        }
    }

    if (has_order_number_filter) {
        const FieldSpec* field = find_field(spec, "OrderNumber");
        if (field) {
            if (field->type != FIELD_UINT64 || field->size != 8 ||
                field->offset + field->size > msg_len) return false;

            const uint64_t order_num = read_u64_be(msg + field->offset);
            bool found = false;
            for (uint64_t value : order_numbers) {
                if (order_num == value) {
                    found = true;
                    break;
                }
            }
            if (!found) return false;
        }
    }

    return true;
}
