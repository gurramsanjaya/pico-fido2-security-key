#include <cstring>
#include "pico/multicore.h"
#include "transaction.h"

#define CTAPHID_INIT_REQ_DATA_SIZE 8
#define CTAPHID_INIT_RESP_DATA_SIZE 17
#define CTAPHID_ERROR_RESP_DATA_SIZE 1
#define CORE1_STARTUP_WAIT_TIME_US 5000000

namespace fido
{

    // TODO: find a better way to do this... (maybe keep track of all cids handed out)
    // doesn't need to be atomic, will be used only on core 0
    // 1 to (BROADCAST_CHANNEL_ID - 1)
    inline static uint32_t cid_counter = 1;

    // bound from 1 to (BROADCAST_CHANNEL_ID - 1)
    uint32_t get_new_cid()
    {
        cid_counter = (cid_counter) % (BROADCAST_CHANNEL_ID - 1) + 1;
        return cid_counter;
    }

    ////// CtapTransaction

    //// core0 stuff

    bool CtapTransaction::init()
    {
        multicore_launch_core1(core1_entry);
        uint32_t status;
        ASSERT_TRUE(multicore_fifo_pop_timeout_us(CORE1_STARTUP_WAIT_TIME_US, &status));
        ASSERT_TRUE(status);
        ASSERT_TRUE(async_context_poll_init_with_defaults(&core0_ctx_));
        for (CtapTransaction &trxn : transactions_)
        {
            ASSERT_TRUE(async_context_add_when_pending_worker(&core0_ctx_.core, &trxn.core0_worker_));
        }
        return true;
    }

    void CtapTransaction::poll_core0()
    {
        async_context_poll(&core0_ctx_.core);
        // TODO: keep alive loop
    }

    void CtapTransaction::handle_pkt_core0(const uint8_t *buf, size_t len)
    {
        if (len != REPORT_SIZE_FIDO)
        {
            // drop packets that do not confirm to report size
            return;
        }
        const CtapPacketBase *base_req_pkt = reinterpret_cast<const CtapPacketBase *>(buf);
        uint32_t cid = base_req_pkt->get_cid();

        if (buf[4] | COMMAND_MASK)
        {
            // check cid == 0 inside (ctaphid_cancel doesn't behave normally - can't send back error for it)
            handle_init_pkt_core0(reinterpret_cast<const CtapInitPacket *>(buf));
        }
        else
        {

            if (cid == 0)
            {
                return send_error_resp_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
            }
            handle_seq_pkt_core0(reinterpret_cast<const CtapSeqPacket *>(buf));
        }
    }

    void CtapTransaction::handle_init_pkt_core0(const CtapInitPacket *init_req_pkt)
    {
        uint32_t cid = init_req_pkt->get_cid();
        // handle ctaphid_cancel first because it is weird
        if (init_req_pkt->ctaphid_code == CtapHIDCode::CTAPHID_CANCEL)
        {
            handle_ctapcancel_pkt_core0(init_req_pkt);
        }
        if (cid == 0)
        {
            return send_error_resp_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
        }
        switch (init_req_pkt->ctaphid_code)
        {
        case CtapHIDCode::CTAPHID_CANCEL:
            handle_ctapinit_pkt_core0(init_req_pkt);
            break;
        case CtapHIDCode::CTAPHID_WINK:
        case CtapHIDCode::CTAPHID_CBOR:
        case CtapHIDCode::CTAPHID_PING:
            handle_init_pkt_common_core0(init_req_pkt);
        default:
            send_error_resp_core0(init_req_pkt->get_cid(), ErrorCode::ERR_INVALID_CMD);
        }
    }

    void handle_init_pkt_common_core0(const CtapInitPacket *init_req_pkt)
    {
        // TODO: the entire bitmask logic
    }

    void CtapTransaction::handle_seq_pkt_core0(const CtapSeqPacket *seq_req_pkt)
    {
        // TODO: the entire bitmask logic
    }

    void CtapTransaction::send_error_resp_core0(uint32_t cid, ErrorCode error_code)
    {
        if (tud_hid_ready())
        {
            CtapInitPacket resp_pkt{};
            resp_pkt.set_cid(cid);
            resp_pkt.ctaphid_code = CtapHIDCode::CTAPHID_ERROR;
            resp_pkt.set_bcnt(CTAPHID_ERROR_RESP_DATA_SIZE);
            resp_pkt.data[0] = (uint8_t)error_code;
            tud_hid_report(REPORT_ID_FIDO, &resp_pkt, sizeof(resp_pkt));
        }
    }

    void CtapTransaction::handle_ctapinit_pkt_core0(const CtapInitPacket *init_req_pkt)
    {
        uint32_t cid = init_req_pkt->get_cid();
        if (init_req_pkt->get_bcnt() != CTAPHID_INIT_REQ_DATA_SIZE)
        {
            return send_error_resp_core0(cid, ErrorCode::ERR_INVALID_LEN);
        }
        if (cid == BROADCAST_CHANNEL_ID)
        {
            // generate new cid and send response immediately
            const uint8_t new_cid = get_new_cid();
            send_ctaphidinit_resp_core0(init_req_pkt, new_cid);
        }
        else
        {
            // cid not broadcast then check if current cid transaction
            for (CtapTransaction &trxn : transactions_)
            {
                // if transmit -> core0 has yet to start the transmit worker (set reset = true)
                // if process -> it may have gone to transmit but core0 has yet to start the transmit worker (set reset = true)
                // if receive -> reset the transaction
                // if idle -> go to next step
                // on transmit/process the transmit work will check reset = true and may decide not to send response.
                TransactionState status = trxn.state_.load(std::memory_order_acquire);
                if (trxn.cid_ == cid)
                {
                    switch (status)
                    {
                    case TransactionState::PROCESS:
                    case TransactionState::TRANSMIT:
                        trxn.reset_.store(true, std::memory_order_release);
                        trxn.cancel_ = false;
                        break;
                    case TransactionState::RECEIVE:
                        // reset
                        trxn.reset_transaction_core0();
                    case TransactionState::IDLE:
                        break;
                    }
                    // send response immediately
                    return send_ctaphidinit_resp_core0(init_req_pkt, cid);
                }
            }
            if (cid <= cid_counter)
            {
                // not present in transaction array but valid cid
                return send_ctaphidinit_resp_core0(init_req_pkt, cid);
            }
            send_error_resp_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
        }
    }

    void CtapTransaction::send_ctaphidinit_resp_core0(const CtapInitPacket *init_req_pkt, uint32_t cid)
    {
        if (tud_hid_ready())
        {
            CtapInitPacket resp_pkt{};
            // convert to network byte order (TODO: check this once)
            uint8_t cid_n = tu_htonl(cid);
            // copy most of the stuff from the request
            std::memcpy(&resp_pkt, init_req_pkt, INIT_PACKET_HEADER_LENGTH + CTAPHID_INIT_REQ_DATA_SIZE);
            resp_pkt.set_bcnt(CTAPHID_INIT_RESP_DATA_SIZE);
            std::memcpy(resp_pkt.data + 8, &cid_n, 4);
            resp_pkt.data[12] = CTAPHID_PROTOCOL_VERSION;
            resp_pkt.data[16] = CAPABILITY_FLAGS;
            tud_hid_report(REPORT_ID_FIDO, &resp_pkt, sizeof(resp_pkt));
        }
    }

    // same as ctaphid_init allocated cid except no error transmission
    void CtapTransaction::handle_ctapcancel_pkt_core0(const CtapInitPacket *init_req_pkt)
    {
        // can't send back errors in ctaphid_cancel...
        uint32_t cid = init_req_pkt->get_cid();
        if (init_req_pkt->get_bcnt() != 0 || cid == BROADCAST_CHANNEL_ID)
        {
            return;
        }
        for (CtapTransaction &trxn : transactions_)
        {
            TransactionState state = trxn.state_.load(std::memory_order_acquire);
            if (trxn.cid_ == cid)
            {
                switch (state)
                {
                case TransactionState::PROCESS:
                case TransactionState::TRANSMIT:
                    trxn.reset_.store(true, std::memory_order_acq_rel);
                    // set the cancel flag (reference only in core0 so non-atomic is fine)
                    trxn.cancel_ = true;
                    break;
                case TransactionState::RECEIVE:
                    // reset and move on...
                    trxn.reset_transaction_core0();
                case TransactionState::IDLE:
                    // move on...
                    break;
                }
                return;
            }
        }
    }

    void CtapTransaction::reset_transaction_core0()
    {
        // doing this so that buf_len_ is synced in both cores
        TransactionState state = this->state_.load(std::memory_order_acquire);
        this->buf_len_ = 0;
        // ignore any previous cancels
        this->cancel_ = false;
        this->state_.compare_exchange_strong(state, TransactionState::IDLE, std::memory_order_release, std::memory_order_acquire);
    }

    //// core1 stuff

    void CtapTransaction::core1_entry()
    {
        if (!core1_init())
        {
            // something went wrong...
            multicore_fifo_push_timeout_us(false, CORE1_STARTUP_WAIT_TIME_US);
        }
        multicore_fifo_push_timeout_us(true, CORE1_STARTUP_WAIT_TIME_US);
        // core1 loop
        while (1)
        {
            async_context_poll(&core1_ctx_.core);
            tight_loop_contents();
        }
    }

    bool CtapTransaction::core1_init()
    {
        ASSERT_TRUE(async_context_poll_init_with_defaults(&core1_ctx_));
        for (CtapTransaction &trxn : transactions_)
        {
            ASSERT_TRUE(async_context_add_when_pending_worker(&core1_ctx_.core, &trxn.core1_worker_));
        }
        return true;
    }
}
