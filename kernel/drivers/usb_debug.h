#ifndef AEGIS_USB_DEBUG_H
#define AEGIS_USB_DEBUG_H

#include <stdint.h>

/* Boot starts on the BSP before timer interrupts. Subsequently xhci_poll
 * owns the transport and delivers its completions in serialized context. */
void usb_debug_boot(void);
void usb_debug_service(void);
void usb_debug_rx(const uint8_t *data, unsigned len);
void usb_debug_tx_done(int ok);
void usb_debug_detach(void);
int usb_debug_listening(void);

#ifdef CONFIG_USB_DEBUG_FTDI
int xhci_debug_attached(void);
int xhci_debug_tx(const uint8_t *data, unsigned len);
#else
int usb_dbc_probe(volatile void *bar, unsigned mapped_bytes);
unsigned usb_dbc_count(void);
void usb_dbc_poll(void);
int usb_dbc_attached(void);
int usb_dbc_tx(const uint8_t *data, unsigned len);
void usb_dbc_stop(void);
void usb_debug_drain(unsigned ms);
#endif

#endif
