#include <cstdlib>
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
    inline static uint32_t cid_counter = 0;

    // bound from 1 to (BROADCAST_CHANNEL_ID - 1)
    uint32_t get_new_cid()
    {
        cid_counter = (cid_counter + 1) % (BROADCAST_CHANNEL_ID - 1);
        return cid_counter + 1;
    }

    ////// CtapTransaction

    //// core0 stuff

    bool CtapTransaction::init()
    {
        multicore_launch_core1(core1_entry);
        uint32_t status;
        ASSERT_TRUE(multicore_fifo_pop_timeout_us(CORE1_STARTUP_WAIT_TIME_US, &status));
        ASSERT_TRUE(status);
        ASSERT_TRUE(async_context_poll_init_with_defaults(&core1_ctx_));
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
                return send_error_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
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
            return send_error_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
        }
        switch (init_req_pkt->ctaphid_code)
        {
        case CtapHIDCode::CTAPHID_CANCEL:
            handle_ctapinit_pkt_core0(init_req_pkt);
            break;
        case CtapHIDCode::CTAPHID_WINK:

        case CtapHIDCode::CTAPHID_CBOR:
        case CtapHIDCode::CTAPHID_PING:

        case CtapHIDCode::CTAPHID_KEEPALIVE:
        default:
            send_error_core0(init_req_pkt->get_cid(), ErrorCode::ERR_INVALID_CMD);
        }
    }

    void CtapTransaction::handle_seq_pkt_core0(const CtapSeqPacket *seq_req_pkt)
    {
    }

    void CtapTransaction::send_error_core0(uint32_t cid, ErrorCode error_code)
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
            return send_error_core0(cid, ErrorCode::ERR_INVALID_LEN);
        }
        if (cid == BROADCAST_CHANNEL_ID)
        {
            const uint8_t new_cid_n = tu_htonl(get_new_cid());
            if (tud_hid_ready())
            {
                CtapInitPacket resp_pkt{};
                // copy most of the stuff from the request
                std::memcpy(&resp_pkt, init_req_pkt, INIT_PACKET_HEADER_LENGTH + CTAPHID_INIT_REQ_DATA_SIZE);
                resp_pkt.set_bcnt(CTAPHID_INIT_RESP_DATA_SIZE);
                std::memcpy(resp_pkt.data + 8, &new_cid_n, 4);
                resp_pkt.data[12] = CTAPHID_PROTOCOL_VERSION;
                resp_pkt.data[16] = CAPABILITY_FLAGS;
                tud_hid_report(REPORT_ID_FIDO, &resp_pkt, sizeof(resp_pkt));
            }
        }
        else
        {
            // cid not broadcast then set the interrupt for current cid transaction
            for (CtapTransaction &trxn : transactions_)
            {
                // we only really care about receiving/processing/transmitting.
                // if its receiving (core 0 is still stuck in this method so we are good)
                // if its processing (core 1 may or may not have completed its processing, but the transmit worker has not started)
                // if its transmitting (core 0 is still here, so the transmit worker has not started)
                TransactionState status = trxn.state_.load(std::memory_order_acquire);
                if (trxn.cid_ == cid)
                {
                    switch (status)
                    {
                    case TransactionState::RECEIVE:
                        // reset and return default init
                        trxn.reset_transaction_core0();
                    case TransactionState::IDLE:
                        // return default init
                        if (tud_hid_ready())
                        {
                            CtapInitPacket resp_pkt{};
                            // copy most of the stuff from the request
                            std::memcpy(&resp_pkt, init_req_pkt, INIT_PACKET_HEADER_LENGTH + CTAPHID_INIT_REQ_DATA_SIZE);
                            resp_pkt.set_bcnt(CTAPHID_INIT_RESP_DATA_SIZE);
                            std::memcpy(resp_pkt.data + 8, &cid, 4);
                            resp_pkt.data[12] = CTAPHID_PROTOCOL_VERSION;
                            resp_pkt.data[16] = CAPABILITY_FLAGS;
                            tud_hid_report(REPORT_ID_FIDO, &resp_pkt, sizeof(resp_pkt));
                        }
                        break;
                    case TransactionState::PROCESS:
                    case TransactionState::TRANSMIT:
                        // add to queue, transmit worker will handle the rest
                        bool reset = trxn.reset_.load(std::memory_order_release);
                        if (trxn.reset_queue_len_ == MAX_RESET_COMMANDS)
                        {
                            // send error
                            return send_error_core0(cid, ErrorCode::ERR_CHANNEL_BUSY);
                        }
                        trxn.reset_queue_[trxn.reset_queue_len_++] = init_req_pkt->ctaphid_code;
                        trxn.reset_.compare_exchange_strong(reset, true, std::memory_order_release, std::memory_order_acquire);
                        break;
                    }
                    return;
                }
            }
            send_error_core0(cid, ErrorCode::ERR_INVALID_CHANNEL);
        }
    }

    void CtapTransaction::handle_ctapcancel_pkt_core0(const CtapInitPacket *init_req_pkt)
    {
        uint32_t cid = init_req_pkt->get_cid();
        if (init_req_pkt->get_bcnt() != 0)
        {
            return;
        }
        for (CtapTransaction &trxn : transactions_)
        {
            TransactionState state = trxn.state_.load(std::memory_order_acquire);
            if (trxn.cid_ == cid)
            {
                if (state == TransactionState::IDLE)
                {
                    // skip
                    break;
                }
                else if (state == TransactionState::RECEIVE)
                {
                    // flush
                    trxn.reset_transaction_core0();
                    break;
                }
                else
                {
                    // either process or transmit state add to reset queue
                    // acquire reset to make sure we have latest reset_* values
                    bool reset = trxn.reset_.load(std::memory_order_acquire);
                    if (trxn.reset_queue_len_ == MAX_RESET_COMMANDS)
                    {
                        // too many reset commands
                        break;
                    }
                    trxn.reset_queue_[trxn.reset_queue_len_++] = init_req_pkt->ctaphid_code;
                    // whether the following successed or not we just move one...
                    trxn.reset_.compare_exchange_strong(reset, std::memory_order_release, std::memory_order_acquire);
                    break;
                }
            }
        }
    }

    void CtapTransaction::reset_transaction_core0()
    {
        TransactionState state = this->state_.load(std::memory_order_acquire);
        this->buf_len_ == 0;
        this->reset_queue_len_ = 0;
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
