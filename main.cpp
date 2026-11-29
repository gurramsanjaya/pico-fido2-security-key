#include "pico/stdlib.h"
#include "tusb.h"
#include "transaction.h"
#include "bsp/board_api.h"
#include "transaction.h"


int main()
{
    board_init();
    tusb_rhport_init_t rh_init = {
        .role = TUSB_ROLE_DEVICE,
        .speed = TUD_OPT_HIGH_SPEED ? TUSB_SPEED_HIGH : TUSB_SPEED_FULL
    };
    TU_ASSERT(tud_rhport_init(BOARD_TUD_RHPORT, &rh_init));
    board_init_after_tusb();
    fido::CtapTransaction::init();
    while (1)
    {
        tud_task();
        fido::CtapTransaction::poll_core0();
    }
    
    return 0;
}

