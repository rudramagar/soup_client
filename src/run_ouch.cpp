#include "application.h"
#include "config.h"
#include "tcp_socket.h"
#include "decoder.h"
#include "soupbintcp.h"
#include "soup_session.h"
#include "scenario.h"
#include "token_store.h"
#include "ouch_stats.h"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstdint>
#include <optional>
#include <string>
#include <ctime>
#include <vector>
#include <sys/socket.h>

namespace {
volatile std::sig_atomic_t stop_signal = 0;
volatile std::sig_atomic_t active_socket = -1;

void handle_stop(int signal) {
    const int saved_errno = errno;
    if (stop_signal == 0) stop_signal = signal;
    // Wake a blocked send or receive. The session loop prints the report.
    if (active_socket >= 0) ::shutdown(active_socket, SHUT_RDWR);
    errno = saved_errno;
}

class OuchStopSignals {
public:
    bool install() {
        struct sigaction action{};
        action.sa_handler = handle_stop;
        sigemptyset(&action.sa_mask);
        sigaddset(&action.sa_mask, SIGINT);
        sigaddset(&action.sa_mask, SIGTERM);

        if (sigaction(SIGINT, &action, &previous_int_) < 0) return false;
        if (sigaction(SIGTERM, &action, &previous_term_) < 0) {
            const int saved_errno = errno;
            sigaction(SIGINT, &previous_int_, nullptr);
            errno = saved_errno;
            return false;
        }

        installed_ = true;
        return true;
    }

    ~OuchStopSignals() {
        if (!installed_) return;
        active_socket = -1;
        sigaction(SIGINT, &previous_int_, nullptr);
        sigaction(SIGTERM, &previous_term_, nullptr);
        stop_signal = 0;
    }

private:
    struct sigaction previous_int_{};
    struct sigaction previous_term_{};
    bool installed_ = false;
};
} // namespace

// OUCH order entry mode
int run_ouch(const AppArgs& args) {
    const AppConfig& cfg = config();
    const ProtocolConfig& proto = cfg.protocol;
    const SessionConfig& sess = cfg.session;
    const bool continuous = args.rate > 0 && !args.sync_token;
    const bool stats_mode = continuous && args.listen_mode && !args.verbose;
    const uint64_t send_limit = continuous ? args.max_messages : 0;

    TcpSocket sock;
    OuchStopSignals stop_signals;
    std::optional<OuchStats> stats;
    uint64_t sent = 0;
    const auto finish_run = [&](int status) {
        const int signal = stop_signal;
        if (signal != 0) {
            std::fprintf(stderr, "OUCH interrupted after %" PRIu64 " sends (signal %d)\n", sent, signal);
            status = 128 + signal;
        }
        if (stats) stats->print_matrix();
        return status;
    };

    if (continuous) {
        stats.emplace(cfg);
        stop_signal = 0;
        if (!stop_signals.install()) {
            std::perror("Failed to install OUCH signal handlers");
            return finish_run(1);
        }
    }

    // Load scenario file
    // Skip on the sync_token mode
    std::vector<Message> messages;
    uint32_t token_count = 0;
    if (!args.sync_token) {
        if (!load_scenario(args.scenario_file, cfg, messages, token_count)) {
            return finish_run(1);
        }
    }

    // Reserve and assign token wire values
    uint32_t base = 0;
    if (args.rate == 0 && token_count > 0) {
        if (!next_tokens(sess.username, token_count, base)) {
            return 1;
        }
        assign_tokens(messages, base);
    }

    // Connect and login
    std::string session_id;
    uint64_t current_seq = 0;

    uint64_t login_seq = 0;
    if (args.has_start_seq) login_seq = args.start_seq;
    if (args.sync_token) login_seq = 0;

    if (stop_signal != 0) return finish_run(1);
    if (!connect_and_login(sock, sess, login_seq, session_id, current_seq,
                           /*is_ouch=*/true)) {
        return finish_run(1);
    }
    if (continuous) active_socket = sock.get_fd();
    if (stop_signal != 0) return finish_run(1);

    // Send burst (finite path only - continuous mode sends from on_idle)
    if (args.rate == 0) {
        for (size_t i = 0; i < messages.size(); i++) {
            const std::vector<uint8_t>& bytes = messages[i].bytes;

            if (!sock.send_bytes(bytes.data(), (int)bytes.size())) {
                std::printf("Send failed on message %zu of %zu\n",
                            i + 1, messages.size());
                break;
            }

            uint16_t pkt_len = (uint16_t)((bytes[0] << 8) | bytes[1]);
            char prefix[64];
            std::snprintf(prefix, sizeof(prefix), ">> (%u,'U'", (unsigned)pkt_len);

            const uint8_t* ouch_payload = &bytes[3];
            uint16_t ouch_len = (uint16_t)(bytes.size() - 3);
            decode_ouch_message(ouch_payload, ouch_len, cfg,
                                std::string(prefix), args.verbose, true);
        }
    }

    // Receive loop with idle-exit
    SessionLoopOptions opts;
    opts.heartbeat_interval_sec = proto.heartbeat_interval_sec;
    opts.server_timeout_sec     = 0;        // OUCH: no server timeout, idle-exit instead
    opts.verbose                = args.verbose;
    opts.ouch_arrows            = true;
    opts.flush_after_receive    = !stats_mode;

    static const int IDLE_TIMEOUT_SEC = 1;
    time_t last_data_time = std::time(0);

    // Continuous mode state
    static const uint32_t TOKEN_CHUNK = 10000;
    uint32_t chunk_used = 0;
    uint32_t scn_idx    = 0;
    time_t   start_time = std::time(0);
    bool send_failed    = false;
    using Clock = std::chrono::steady_clock;
    constexpr auto REPLY_DRAIN_TIME = std::chrono::seconds(2);
    std::optional<Clock::time_point> drain_until;

    // Sync token
    uint32_t max_token = 0;

    if (continuous) {
        if (!next_tokens(sess.username, TOKEN_CHUNK, base)) return finish_run(1);
    }

    if (stats_mode) stats->start_rows(current_seq);

    SessionExit rc = run_session(sock, opts,
        // on_sequenced — one OUCH server reply arrived
        [&](const uint8_t* payload, uint16_t payload_len, uint16_t pkt_len) {
            if (stats) stats->on_reply(payload, payload_len);
            if (stats_mode) return true;

            if (args.sync_token) {
                if (payload_len >= 13) {
                    uint32_t tok = read_u32_be(payload + 9);
                    if (tok > max_token) max_token = tok;
                }
                last_data_time = std::time(0);
                return true;
            }

            if (payload_len == 0) {
                last_data_time = std::time(0);
                return true;
            }

            char prefix[64];
            std::snprintf(prefix, sizeof(prefix), "<< (%u,'S'", (unsigned)pkt_len);
            decode_ouch_message(payload, payload_len, cfg,
                                std::string(prefix), args.verbose);

            last_data_time = std::time(0);
            return true;
        },
        // on_idle - rate mode sends paced messages;
        // otherwise idle-exit logic
        [&](time_t now) {
            if (stop_signal != 0) return false;
            if (stats_mode) stats->report_due();
            if (drain_until) return Clock::now() < *drain_until;

            if (continuous) {
                // How many messages should we have sent by elapsed time?
                if (now <= start_time) return true;
                const auto elapsed_sec = static_cast<uint64_t>(now - start_time);
                uint64_t target = elapsed_sec * args.rate;
                if (send_limit != 0) target = std::min(target, send_limit);

                while (sent < target) {
                    if (stop_signal != 0) return false;
                    // Top up tokens if running low
                    if (chunk_used + token_count > TOKEN_CHUNK) {
                        if (!next_tokens(sess.username, TOKEN_CHUNK, base)) {
                            send_failed = true;
                            return false;
                        }
                        chunk_used = 0;
                    }
                    // Assign fresh tokens at start of each scenario iteration
                    if (scn_idx == 0) {
                        assign_tokens(messages, base + chunk_used);
                        chunk_used += token_count;
                    }

                    const std::vector<uint8_t>& bytes = messages[scn_idx].bytes;
                    if (!sock.send_bytes(bytes.data(), (int)bytes.size())) {
                        if (stop_signal != 0) return false;
                        std::fprintf(stderr, "Failed to send OUCH message after %" PRIu64 " successful sends\n", sent);
                        send_failed = true;
                        return false;
                    }

                    if (stats) stats->on_sent(bytes[3]);
                    if (!stats_mode) {
                        uint16_t pkt_len = (uint16_t)((bytes[0] << 8) | bytes[1]);
                        char prefix[64];
                        std::snprintf(prefix, sizeof(prefix), ">> (%u,'U'", (unsigned)pkt_len);
                        decode_ouch_message(&bytes[3], (uint16_t)(bytes.size() - 3),
                                            cfg, std::string(prefix), args.verbose, true);
                    }

                    sent++;
                    scn_idx++;
                    if (scn_idx >= messages.size()) scn_idx = 0;
                }

                if (send_limit != 0 && sent == send_limit) {
                    drain_until = Clock::now() + REPLY_DRAIN_TIME;
                }
                return true;
            }

            // Original behavior (rate == 0)
            if (args.listen_mode) return true;
            return (now - last_data_time) < IDLE_TIMEOUT_SEC;
        });

    if (stats) stats->finish();
    if (stop_signal != 0) return finish_run(1);

    if (args.sync_token) {
        if (max_token > 0) {
            sync_next_token(sess.username, max_token);
            std::printf("[Synced: OrderToken=%u]\n", (unsigned)max_token);
        } else {
            std::printf("[]\n");
        }
        sock.close();
        return 0;
    }

    if (rc == SESSION_END_OF_SESSION) {
        std::printf("<< (1,'Z')\n");
    }

    if (send_limit != 0 && sent < send_limit) {
        std::fprintf(stderr, "OUCH stopped after %" PRIu64 " of %" PRIu64 " requested sends\n",
                     sent, send_limit);
        return finish_run(1);
    }
    if (send_failed) return finish_run(1);

    if (rc == SESSION_OK) {
        if (!send_logout(sock) && continuous) {
            if (stop_signal == 0) {
                std::fprintf(stderr, "Failed to log out of OUCH after %" PRIu64 " sends\n", sent);
            }
            return finish_run(1);
        }
    } else if (rc != SESSION_END_OF_SESSION) {
        if (continuous) {
            std::fprintf(stderr, "OUCH connection failed after %" PRIu64 " sends\n", sent);
        }
        return finish_run(1);
    }

    return finish_run(0);
}
