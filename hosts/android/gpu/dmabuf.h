#ifndef APPINE_DMABUF_H
#define APPINE_DMABUF_H

// Guest dma-buf emulation on Android Hardware Buffers. The guest sees
// VK_EXT_external_memory_dma_buf and VK_EXT_image_drm_format_modifier with only
// DRM_FORMAT_MOD_LINEAR. The host driver sees the AHB handle type and optimal
// tiling. This half needs only the Vulkan headers; dmabuf_ahb.c owns the
// AHBs.
#include <stdbool.h>
#include <stdint.h>
#include "venus-protocol/vulkan_core.h"

#define APPINE_DRM_FORMAT_MOD_LINEAR 0ull
// The guest's blobs are whole 4 KiB pages: the kernel's
// VIRTGPU_RESOURCE_CREATE_BLOB refuses other sizes (core/kernel/src/syscall/gpu.rs).
#define APPINE_DMABUF_PAGE 4096ull

static inline bool appine_dmabuf_align_page(uint64_t size, uint64_t *aligned) {
    if (size > UINT64_MAX - (APPINE_DMABUF_PAGE - 1))
        return false;
    *aligned = (size + APPINE_DMABUF_PAGE - 1) & ~(APPINE_DMABUF_PAGE - 1);
    return true;
}

// AHardwareBuffer_Format and AHardwareBuffer_UsageFlags values from the NDK.
// B8G8R8A8 is gralloc's HAL_PIXEL_FORMAT_BGRA_8888, which the NDK does not name.
enum {
    APPINE_AHB_R8G8B8A8_UNORM = 1,
    APPINE_AHB_R8G8B8_UNORM = 3,
    APPINE_AHB_R5G6B5_UNORM = 4,
    APPINE_AHB_B8G8R8A8_UNORM = 5,
    APPINE_AHB_R16G16B16A16_FLOAT = 0x16,
    APPINE_AHB_BLOB = 0x21,
    APPINE_AHB_R10G10B10A2_UNORM = 0x2b,
};
#define APPINE_AHB_CPU_READ_OFTEN 3ull
#define APPINE_AHB_CPU_WRITE_OFTEN (3ull << 4)
#define APPINE_AHB_GPU_SAMPLED_IMAGE (1ull << 8)
#define APPINE_AHB_GPU_FRAMEBUFFER (1ull << 9)
#define APPINE_AHB_PROTECTED_CONTENT (1ull << 14)
#define APPINE_AHB_GPU_DATA_BUFFER (1ull << 24)
#define APPINE_AHB_GPU_CUBE_MAP (1ull << 25)

struct AHardwareBuffer;

// The fields of AHardwareBuffer_Desc this file reads. stride is in pixels.
struct appine_ahb_desc {
    uint32_t width;
    uint32_t height;
    uint32_t layers;
    uint32_t format;
    uint32_t stride;
};

// A guest image created with VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT. Its host
// image is an optimal-tiling AHB image, which needs a bound AHB before Vulkan
// reports its requirements or layout.
struct appine_dmabuf_image {
    VkFormat format;
    // The AHB's format: format, or the UNORM format of an SRGB one.
    VkFormat host_format;
    uint32_t width;
    uint32_t height;
    uint32_t bpp;
    uint32_t ahb_format;
    uint64_t ahb_usage;
    // An explicit-modifier image imports its memory; a modifier-list image gets
    // an AHB at creation.
    bool explicit_layout;
    VkSubresourceLayout plane;
    struct AHardwareBuffer *ahb;
    VkDeviceSize size;
    uint32_t memory_types;
};

bool appine_dmabuf_format(VkFormat format, uint32_t *ahb_format, uint32_t *bpp);
// The format of the host image behind format: the UNORM format for SRGB, which
// AHBs do not have (VUID-VkMemoryAllocateInfo-pNext-02387).
VkFormat appine_dmabuf_host_format(VkFormat format);
// The bytes of a BLOB AHB or of a linear image AHB in one of the formats above;
// false for any other AHB.
bool appine_dmabuf_ahb_size(const struct appine_ahb_desc *desc, uint64_t *size);
// AHB usage for an image (AHardwareBuffer Usage Equivalence) plus CPU access,
// which makes gralloc choose a linear layout.
uint64_t appine_dmabuf_image_usage(VkImageUsageFlags usage, VkImageCreateFlags flags);
uint64_t appine_dmabuf_buffer_usage(void);

// The host needs emulation when it has AHBs, external_memory_fd, and
// image_format_list (core 1.2 or extension), but neither dma-buf extension.
bool appine_dmabuf_wanted(bool host_ahb, bool host_dma_buf, bool host_modifier,
                          bool host_memory_fd, bool host_image_format_list);
// Whether a non-modifier image create info names the DMA_BUF handle type.
bool appine_dmabuf_image_has_dmabuf(const VkImageCreateInfo *info);
// Appends the emulated extensions not already in exts (room for two more).
uint32_t appine_dmabuf_add_extensions(VkExtensionProperties *exts, uint32_t count,
                                      uint32_t (*spec_version)(const char *name));
// Removes the emulated extensions from a device's enabled list.
uint32_t appine_dmabuf_filter_extensions(const char **names, uint32_t count);

// The guest's view formats an SRGB image may carry, plus UNORM and SRGB.
#define APPINE_DMABUF_VIEW_FORMATS 64
// The structs appine_dmabuf_rewrite_image may chain into the host's create
// info; they live as long as that.
struct appine_dmabuf_chain {
    VkExternalMemoryImageCreateInfo external;
    VkImageFormatListCreateInfo list;
    VkFormat formats[APPINE_DMABUF_VIEW_FORMATS];
};
// Rewrites a modifier-tiling image in place for the host and fills img. An
// SRGB image becomes a mutable UNORM image that lists SRGB views.
VkResult appine_dmabuf_rewrite_image(VkImageCreateInfo *info, struct appine_dmabuf_chain *local,
                                     struct appine_dmabuf_image *img);
// Rewrites the external-memory struct of a buffer or allocation for the host.
void appine_dmabuf_rewrite_buffer(VkBufferCreateInfo *info);

// Queries the guest sends for the DMA_BUF handle type or modifier tiling,
// answered by asking the host for the AHB handle type and translating back.
VkResult appine_dmabuf_image_format_properties(PFN_vkGetPhysicalDeviceImageFormatProperties2 host,
                                               VkPhysicalDevice device,
                                               VkPhysicalDeviceImageFormatInfo2 *info,
                                               VkImageFormatProperties2 *props);
void appine_dmabuf_format_properties(PFN_vkGetPhysicalDeviceFormatProperties2 host, VkPhysicalDevice device,
                                     VkFormat format, VkFormatProperties2 *props);
void appine_dmabuf_external_buffer_properties(PFN_vkGetPhysicalDeviceExternalBufferProperties host,
                                              VkPhysicalDevice device, VkPhysicalDeviceExternalBufferInfo *info,
                                              VkExternalBufferProperties *props);
// Translates host AHB properties to the guest's DMA_BUF handle type.
void appine_dmabuf_fix_external_properties(VkExternalMemoryProperties *props);

// Memory types for AHB-backed images: the guest cannot map them, so prefer the
// types it does not see as host-visible.
uint32_t appine_dmabuf_image_memory_types(uint32_t types, const VkPhysicalDeviceMemoryProperties *props);
// The memory type to import an AHB with (VUID-VkMemoryAllocateInfo-memoryTypeIndex-02385): the
// guest's type index if the AHB's types (allowed) include it, else the lowest allowed type with the
// same heap and the same property flags, both as the guest sees them (guest) and on the host
// (host); UINT32_MAX if there is none.
uint32_t appine_dmabuf_import_memory_type(uint32_t index, uint32_t allowed,
                                          const VkPhysicalDeviceMemoryProperties *guest,
                                          const VkPhysicalDeviceMemoryProperties *host);
// Requires whole pages, so that the guest's allocation fits its blob.
void appine_dmabuf_image_requirements(const struct appine_dmabuf_image *img, VkMemoryRequirements2 *reqs);
// Plane 0 of a linear AHB, as AHardwareBuffer_describe reports it.
bool appine_dmabuf_plane_layout(const struct appine_dmabuf_image *img, const struct appine_ahb_desc *desc,
                                VkImageAspectFlags aspect, VkSubresourceLayout *layout);
// Whether an AHB can back img (VkMemoryAllocateInfo VUIDs 02387 and 02388,
// and an explicit layout's plane 0).
bool appine_dmabuf_matches(const struct appine_dmabuf_image *img, const struct appine_ahb_desc *desc);

enum appine_dmabuf_alloc {
    APPINE_DMABUF_NONE,     // not ours: the decoder's ordinary path
    APPINE_DMABUF_IMAGE,    // dedicated to a modifier image: import its AHB
    APPINE_DMABUF_BUFFER,   // a DMA_BUF export: allocate a BLOB AHB
    APPINE_DMABUF_IMPORT,   // VkImportMemoryResourceInfoMESA of an AHB resource
    APPINE_DMABUF_INVALID,  // a DMA_BUF export or AHB import for a non-modifier image
};
// image is the dedicated image's state, NULL for none or for an ordinary image.
enum appine_dmabuf_alloc appine_dmabuf_classify(const VkMemoryAllocateInfo *info, bool resource_ahb,
                                                bool dedicated_image, const struct appine_dmabuf_image *image);
// Removes VkImportMemoryResourceInfoMESA and the DMA_BUF export from info.
void appine_dmabuf_strip_allocate_info(VkMemoryAllocateInfo *info);
#endif
