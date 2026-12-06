#pragma once
#include "pico/async_context.h"
#include "pico/async_context_poll.h"
#include "usb_descriptors.h"
#include <atomic>

// delete copy and move semantics
#define DELETE_COPY_AND_MOVE_CONSTRUCTORS(type) \
    type(const type &) = delete;                \
    type &operator=(const type &) = delete;     \
    type(type &&) = delete;                     \
    type &operator=(type &&) = delete;

#define ASSERT_TRUE(expr) \
    do                    \
    {                     \
        if (!(expr))      \
        {                 \
            return false; \
        }                 \
    } while (0);

#define MAX_TRANSACTIONS 4
#define MAX_RESET_COMMANDS 5
#define BROADCAST_CHANNEL_ID 0xffffffff
#define CTAPHID_PROTOCOL_VERSION 2

#define CAPABILITY_WINK 0x01
#define CAPABILITY_CBOR 0x04
#define CAPABILITY_NMSG 0x08
#define CAPABILITY_FLAGS (CAPABILITY_WINK | CAPABILITY_CBOR)

// max total payload possible is actually: 7609 = (64 - 7) + 128 * (64 - 5)
// but keeping it small for simplicity
#define MAX_PAYLOAD_LENGTH 1024
#define INIT_PACKET_HEADER_LENGTH 7
#define SEQ_PACKET_HEADER_LENGTH 5
#define INIT_DATA_MAX_LENGTH (REPORT_SIZE_FIDO - INIT_PACKET_HEADER_LENGTH)
#define SEQ_DATA_MAX_LENGTH (REPORT_SIZE_FIDO - SEQ_PACKET_HEADER_LENGTH)
#define MAX_SEQ ((MAX_PAYLOAD_LENGTH - INIT_DATA_MAX_LENGTH + SEQ_DATA_MAX_LENGTH - 1) / SEQ_DATA_MAX_LENGTH)
#define COMMAND_MASK (1 << 7) // to distinguish init pkt from seq pkt

// change the bitmask base type to uint16_t/uint32_t as needed...
using bitmask_t = uint8_t;
#define BITMASK_TYPE_SIZE sizeof(bitmask_t)
#define BITMASK_SIZE ((MAX_SEQ + BITMASK_TYPE_SIZE - 1) / BITMASK_TYPE_SIZE)

namespace fido
{
    // the following is controlled by core0:
    // 1. idle -> receiving (when initialization packet is received and sequence packets soon to follow)
    // 2. receiving -> processing (when all continuation packets are received)
    // 3. receiving -> idle (when cancel)
    // 4. transmitting -> idle (after processing in core1 and context back to core0, after transmitting)

    // the following is controlled by core1
    // 1. processing -> transmitting (after processing, before context shifts back to core0)
    enum class TransactionState : uint8_t
    {
        IDLE,
        RECEIVE,
        PROCESS,
        TRANSMIT,
    };

    enum class CtapHIDCode : uint8_t
    {
        CTAPHID_PING = 0x01 | COMMAND_MASK,
        // CTAPHID_MSG = 0x03,
        CTAPHID_LOCK = 0x04 | COMMAND_MASK,
        CTAPHID_INIT = 0x06 | COMMAND_MASK,
        // TODO: use led for this...
        CTAPHID_WINK = 0x08 | COMMAND_MASK,
        CTAPHID_CBOR = 0x10 | COMMAND_MASK,
        CTAPHID_CANCEL,
        CTAPHID_KEEPALIVE = 0x3B | COMMAND_MASK,
        CTAPHID_ERROR = 0x3F | COMMAND_MASK,
    };

    // these are similar to CTAP1 error codes.
    enum class ErrorCode : uint8_t
    {
        ERR_INVALID_CMD = 0x01,
        ERR_INVALID_PAR,
        ERR_INVALID_LEN,
        ERR_INVALID_SEQ,
        ERR_MSG_TIMEOUT,
        ERR_CHANNEL_BUSY,
        ERR_LOCK_REQUIRED = 0x0A,
        ERR_INVALID_CHANNEL,
        ERR_OTHER = 0x7F,
    };

#pragma pack(push, 1)

    struct CtapPacketBase
    {
    protected:
        uint32_t cid_;

    public:
        CtapPacketBase() : cid_(0) {};
        DELETE_COPY_AND_MOVE_CONSTRUCTORS(CtapPacketBase)

        inline uint32_t get_cid() const
        {
            return tu_ntohl(cid_);
        }

        inline void set_cid(uint32_t cid)
        {
            cid_ = tu_htonl(cid);
        }
    };

    struct CtapInitPacket : CtapPacketBase
    {
    public:
        CtapHIDCode ctaphid_code;

    protected:
        uint16_t bcnt_;

    public:
        uint8_t data[INIT_DATA_MAX_LENGTH];

        CtapInitPacket() : bcnt_(0), data({0}) {};
        DELETE_COPY_AND_MOVE_CONSTRUCTORS(CtapInitPacket)

        inline uint16_t get_bcnt() const
        {
            return tu_ntohs(bcnt_);
        }

        inline void set_bcnt(uint16_t bcnt)
        {
            bcnt_ = tu_htons(bcnt);
        }
    };

    struct CtapSeqPacket : CtapPacketBase
    {
    public:
        uint8_t seq_id;
        uint8_t data[SEQ_DATA_MAX_LENGTH];

        CtapSeqPacket() : data({0}) {};
        DELETE_COPY_AND_MOVE_CONSTRUCTORS(CtapSeqPacket)
    };

#pragma pack(pop)

    class CtapTransaction
    {
    private:
        // accessed and set in both cores.
        std::atomic<TransactionState> state_ = TransactionState::IDLE;
        // using this for both request and response
        uint8_t buf_[MAX_PAYLOAD_LENGTH] = {0};
        size_t buf_len_ = 0;
        uint32_t cid_ = 0;
        CtapHIDCode ctaphid_code_ = CtapHIDCode::CTAPHID_INIT;

        // main flag whether ctaphid_init (allocated cid) or ctaphid_cancel has been received
        // accessed in both cores
        std::atomic_bool reset_ = false;

        // accessed only core0
        // to determine whether ctphid_cancel received or not
        bool cancel_ = false;
        // seq packet tracking
        uint8_t seq_bitmask_[BITMASK_SIZE] = {0};
        // maximum possible seq according to fido docs can only be 127 (therefor uint8_t)
        // seq can only be less than this value
        uint8_t seq_boundary_ = 0;

        async_when_pending_worker_t core1_worker_ = {
            .do_work = &CtapTransaction::process_transaction_cb_core1,
            .user_data = this,
        };
        async_when_pending_worker_t core0_worker_ = {
            .do_work = &CtapTransaction::send_transaction_response_cb_core0,
            .user_data = this,
        };

    public:
        CtapTransaction() {}
        DELETE_COPY_AND_MOVE_CONSTRUCTORS(CtapTransaction)

    private:
        inline static async_context_poll_t core0_ctx_;
        inline static async_context_poll_t core1_ctx_;
        static CtapTransaction transactions_[MAX_TRANSACTIONS];

        // core 0 methods (need to be very quick)
        static void handle_init_pkt_core0(const CtapInitPacket *init_req_pkt);
        static void handle_seq_pkt_core0(const CtapSeqPacket *seq_req_pkt);
        static void send_error_resp_core0(uint32_t cid, ErrorCode error_code);
        static void send_ctaphidinit_resp_core0(const CtapInitPacket *init_req_pkt, uint32_t cid);

        static void handle_ctapinit_pkt_core0(const CtapInitPacket *init_req_pkt);
        static void handle_ctapcancel_pkt_core0(const CtapInitPacket *init_req_pkt);
        static void handle_init_pkt_common_core0(const CtapInitPacket *init_req_pkt);

        void manage_bitmask_init_pkt_core0(const CtapInitPacket *init_req_pkt);
        void manage_bitmask_seq_pkt_core0(const CtapSeqPacket *seq_req_pkt);
        void reset_transaction_core0();

        // core 0 worker method (for transmission)
        static void send_transaction_response_cb_core0(async_context_t *context, async_when_pending_worker *worker);
        static void send_keep_alive_cb_core0(async_context_t *context, async_work_on_timeout *timeout);

    public:
        static bool init();
        static void poll_core0();
        static void handle_pkt_core0(const uint8_t *buff, size_t len);

        // core 1 methods
    private:
        void handle_ctapping_pkt_core1();
        void handle_ctapcbor_pkt_core1();

        // core 1 worker method (for processing)
        static void process_transaction_cb_core1(async_context_t *context, async_when_pending_worker *worker);

        static void core1_entry();
        static bool core1_init();
    };

    inline CtapTransaction CtapTransaction::transactions_[MAX_TRANSACTIONS];

}