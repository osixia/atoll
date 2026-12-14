#include <spice-client.h>
void atoll_clipboard_setup(SpiceMainChannel *channel);
void atoll_clipboard_start(unsigned long long id, const void *text, int size, int read);
void atoll_clipboard_cancel(unsigned long long id);
