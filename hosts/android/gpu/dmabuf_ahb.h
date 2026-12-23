#ifndef APPINE_DMABUF_AHB_H
#define APPINE_DMABUF_AHB_H

// The AHBs behind the decoder's dma-buf emulation (dmabuf.h). The caller
// includes either the Venus protocol headers or the Android Vulkan headers.
#include "dmabuf.h"

struct AHardwareBuffer;
void appine_ahb_acquire(struct AHardwareBuffer *buffer);
// Accepts NULL.
void appine_ahb_release(struct AHardwareBuffer *buffer);
void appine_ahb_describe(struct AHardwareBuffer *buffer, struct appine_ahb_desc *desc);
// Returns a socket that carries a reference to buffer, like a forward BLOB.
int appine_export_ahb(struct AHardwareBuffer *buffer);
VkResult appine_ahb_memory_properties(VkDevice device, struct AHardwareBuffer *buffer, VkDeviceSize *size,
                                      uint32_t *types);
// Allocates img's AHB and fills its size and memory types.
VkResult appine_dmabuf_allocate_image(VkDevice device, struct appine_dmabuf_image *img,
                                      const VkPhysicalDeviceMemoryProperties *props);
struct AHardwareBuffer *appine_dmabuf_allocate_buffer(uint64_t size);
// Imports buffer, keeping the caller's reference, at the AHB's own size.
VkResult appine_dmabuf_import(VkDevice device, struct AHardwareBuffer *buffer, uint32_t index,
                              const VkMemoryAllocateInfo *info, VkDeviceMemory *memory, VkDeviceSize *size);
#endif
