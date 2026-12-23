// What decoder_test.c reads back from fake_host.c.
#ifndef APPINE_TEST_FAKE_HOST_H
#define APPINE_TEST_FAKE_HOST_H
#include <stdint.h>
#include "venus-protocol/vulkan_core.h"

int fake_host_live_ahbs(void);

// The last vkCreateImage the host saw.
struct fake_host_image {
    VkFormat format;
    VkImageCreateFlags flags;
    uint32_t view_count;
    VkFormat views[8];
};
const struct fake_host_image *fake_host_last_image(void);
#endif
