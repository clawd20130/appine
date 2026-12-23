// What decoder_test.c reads back from fake_host.c.
#ifndef APPINE_TEST_FAKE_HOST_H
#define APPINE_TEST_FAKE_HOST_H
#include <stdint.h>
#include "venus-protocol/vulkan_core.h"

int fake_host_live_ahbs(void);
// The next count AHardwareBuffer_allocate calls fail, or the next count AHB
// imports (vkAllocateMemory with VkImportAndroidHardwareBufferInfoANDROID).
void fake_host_fail_allocations(int count);
void fake_host_fail_imports(int count);
// The memory types the host allows for BLOB AHBs (0: 0x3f8, types 3-9).
void fake_host_blob_memory_types(uint32_t types);
// The type of the host's last vkAllocateMemory.
uint32_t fake_host_last_memory_type(void);

// The last vkCreateImage the host saw.
struct fake_host_image {
    VkFormat format;
    VkImageCreateFlags flags;
    uint32_t view_count;
    VkFormat views[8];
};
const struct fake_host_image *fake_host_last_image(void);
#endif
