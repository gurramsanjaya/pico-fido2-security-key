#pragma once
#include <tusb.h> 

#define REPORT_SIZE_FIDO 64

enum
{
    REPORT_ID_FIDO = 1
};

enum
{
    ITF_NUM_HID,
    ITF_NUM_TOTAL
};


#define  CONFIG_TOTAL_LEN  (TUD_CONFIG_DESC_LEN + TUD_HID_INOUT_DESC_LEN)