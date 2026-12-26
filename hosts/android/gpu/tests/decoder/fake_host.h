// What decoder_test.c reads back from fake_host.c.
#ifndef APPINE_TEST_FAKE_HOST_H
#define APPINE_TEST_FAKE_HOST_H
#include <stdbool.h>
#include <stdint.h>
#include "venus-protocol/vulkan_core.h"

int fake_host_live_ahbs(void);
// The next count AHardwareBuffer_allocate calls fail, or the next count AHB
// imports (vkAllocateMemory with VkImportAndroidHardwareBufferInfoANDROID),
// or the next count vkGetAndroidHardwareBufferPropertiesANDROID calls fail.
void fake_host_fail_allocations(int count);
void fake_host_fail_imports(int count);
void fake_host_fail_ahb_properties(int count);
// The memory types the host allows for BLOB AHBs (0: 0x3f8, types 3-9).
void fake_host_blob_memory_types(uint32_t types);
// The type of the host's last vkAllocateMemory.
uint32_t fake_host_last_memory_type(void);
// Whether the host's last vkAllocateMemory pNext chain contained VkMemoryDedicatedAllocateInfo.
bool fake_host_last_alloc_had_dedicated(void);
// Whether the host's last vkAllocateMemory pNext chain contained VkMemoryAllocateFlagsInfo.
bool fake_host_last_alloc_had_flags(void);
// Configures the physical device's API version and optional extensions.
void fake_host_set_caps(uint32_t api_version, bool has_memory_fd, bool has_image_format_list);
// Whether the last vkCreateDevice enabled extension name.
bool fake_host_last_device_has_extension(const char *name);
// Counts host memory-use / image-query calls for verifying decoder guards.
int fake_host_memory_calls(void);
void fake_host_reset_memory_calls(void);
int fake_host_image_calls(void);
void fake_host_reset_image_calls(void);

// The last vkCreateImage the host saw.
struct fake_host_image {
    VkFormat format;
    VkImageCreateFlags flags;
    uint32_t view_count;
    VkFormat views[8];
};
const struct fake_host_image *fake_host_last_image(void);
#endif
