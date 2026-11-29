#include "tusb.h"
#include "usb_descriptors.h"

#define USB_BCD 0x0200
#define USB_VENDOR 0x1C1C
#define USB_PRODUCT 0x0001

static tusb_desc_device_t const desc_device = {
    .bLength = sizeof(tusb_desc_device_t),
    .bDescriptorType = TUSB_DESC_DEVICE,
    .bcdUSB = USB_BCD,
    .bDeviceClass = 0x03,
    .bDeviceSubClass = 0x00,
    .bDeviceProtocol = 0x00,
    .bMaxPacketSize0 = CFG_TUD_ENDPOINT0_SIZE,

    .idVendor = USB_VENDOR,
    .idProduct = USB_PRODUCT,
    .bcdDevice = 0x0100,

    .iManufacturer = 0x01,
    .iProduct = 0x02,
    .iSerialNumber = 0x03,

    .bNumConfigurations = 0x01,
};

static tusb_desc_configuration_t const desc_configuration = {

};

static uint8_t const desc_config[] = {
    TUD_CONFIG_DESCRIPTOR(1, ITF_NUM_TOTAL, 0, CONFIG_TOTAL_LEN, 0x00, 100),
};

static uint8_t const desc_hid_report[] = {
    TUD_HID_REPORT_DESC_FIDO_U2F(REPORT_SIZE_FIDO, HID_REPORT_ID(REPORT_ID_FIDO)),
};

extern "C"
{

    static uint8_t const *tud_descriptor_device_cb(void)
    {
        return (uint8_t const *)&desc_device;
    }

    static uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
    {
        (void)instance;
        return desc_hid_report;
    }
}