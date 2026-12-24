#define VK_USE_PLATFORM_ANDROID_KHR
#include <android/hardware_buffer.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include "dmabuf_ahb.h"

_Static_assert((uint32_t)APPINE_AHB_R8G8B8A8_UNORM == (uint32_t)AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM &&
                   (uint32_t)APPINE_AHB_R8G8B8_UNORM == (uint32_t)AHARDWAREBUFFER_FORMAT_R8G8B8_UNORM &&
                   (uint32_t)APPINE_AHB_R5G6B5_UNORM == (uint32_t)AHARDWAREBUFFER_FORMAT_R5G6B5_UNORM &&
                   (uint32_t)APPINE_AHB_R16G16B16A16_FLOAT == (uint32_t)AHARDWAREBUFFER_FORMAT_R16G16B16A16_FLOAT &&
                   (uint32_t)APPINE_AHB_BLOB == (uint32_t)AHARDWAREBUFFER_FORMAT_BLOB &&
                   (uint32_t)APPINE_AHB_R10G10B10A2_UNORM == (uint32_t)AHARDWAREBUFFER_FORMAT_R10G10B10A2_UNORM,
               "AHardwareBuffer formats");
_Static_assert(APPINE_AHB_CPU_READ_OFTEN == AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN &&
                   APPINE_AHB_CPU_WRITE_OFTEN == AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN &&
                   APPINE_AHB_GPU_SAMPLED_IMAGE == AHARDWAREBUFFER_USAGE_GPU_SAMPLED_IMAGE &&
                   APPINE_AHB_GPU_FRAMEBUFFER == AHARDWAREBUFFER_USAGE_GPU_FRAMEBUFFER &&
                   APPINE_AHB_PROTECTED_CONTENT == AHARDWAREBUFFER_USAGE_PROTECTED_CONTENT &&
                   APPINE_AHB_GPU_DATA_BUFFER == AHARDWAREBUFFER_USAGE_GPU_DATA_BUFFER &&
                   APPINE_AHB_GPU_CUBE_MAP == AHARDWAREBUFFER_USAGE_GPU_CUBE_MAP,
               "AHardwareBuffer usages");

void appine_ahb_acquire(AHardwareBuffer *buffer) {
    AHardwareBuffer_acquire(buffer);
}

void appine_ahb_release(AHardwareBuffer *buffer) {
    if (buffer)
        AHardwareBuffer_release(buffer);
}

void appine_ahb_describe(AHardwareBuffer *buffer, struct appine_ahb_desc *desc) {
    AHardwareBuffer_Desc d;
    AHardwareBuffer_describe(buffer, &d);
    *desc = (struct appine_ahb_desc){
        .width = d.width, .height = d.height, .layers = d.layers, .format = d.format, .stride = d.stride};
}

// Like appine_export_android_blob, for an AHB the decoder already holds.
int appine_export_ahb(AHardwareBuffer *buffer) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair))
        return -1;
    int result = AHardwareBuffer_sendHandleToUnixSocket(buffer, pair[0]);
    close(pair[0]);
    if (!result)
        return pair[1];
    close(pair[1]);
    return -1;
}

static VkResult ahb_properties(VkDevice device, AHardwareBuffer *buffer, VkAndroidHardwareBufferPropertiesANDROID *props) {
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID get =
        (PFN_vkGetAndroidHardwareBufferPropertiesANDROID)vkGetDeviceProcAddr(
            device, "vkGetAndroidHardwareBufferPropertiesANDROID");
    return get ? get(device, buffer, props) : VK_ERROR_INVALID_EXTERNAL_HANDLE;
}

VkResult appine_ahb_memory_properties(VkDevice device, AHardwareBuffer *buffer, VkDeviceSize *size,
                                      uint32_t *types) {
    VkAndroidHardwareBufferPropertiesANDROID props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID};
    VkResult result = ahb_properties(device, buffer, &props);
    *size = props.allocationSize;
    *types = props.memoryTypeBits;
    return result;
}

// Like appine_import_blob, but keeps the caller's reference and reports the
// AHB's allocation size (VUID-VkMemoryAllocateInfo-allocationSize-02383). The
// guest may ask for that size rounded up to pages.
VkResult appine_dmabuf_import(VkDevice device, AHardwareBuffer *buffer, uint32_t index,
                              const VkMemoryAllocateInfo *info, VkDeviceMemory *memory, VkDeviceSize *size) {
    VkAndroidHardwareBufferPropertiesANDROID props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID};
    if (index >= 32 || ahb_properties(device, buffer, &props) != VK_SUCCESS ||
        props.allocationSize > UINT64_MAX - (APPINE_DMABUF_PAGE - 1) ||
        ((props.allocationSize + APPINE_DMABUF_PAGE - 1) & ~(APPINE_DMABUF_PAGE - 1)) < info->allocationSize ||
        !(props.memoryTypeBits & (1u << index)))
        return VK_ERROR_INVALID_EXTERNAL_HANDLE;
    VkImportAndroidHardwareBufferInfoANDROID import = {
        .sType = VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID,
        .pNext = info->pNext,
        .buffer = buffer};
    VkMemoryAllocateInfo alloc = *info;
    alloc.pNext = &import;
    alloc.allocationSize = props.allocationSize;
    alloc.memoryTypeIndex = index;
    *size = props.allocationSize;
    return vkAllocateMemory(device, &alloc, NULL, memory);
}

VkResult appine_dmabuf_allocate_image(VkDevice device, struct appine_dmabuf_image *img,
                                      const VkPhysicalDeviceMemoryProperties *mem) {
    AHardwareBuffer_Desc desc = {
        .width = img->width, .height = img->height, .layers = 1, .format = img->ahb_format, .usage = img->ahb_usage};
    AHardwareBuffer *buffer;
    if (AHardwareBuffer_allocate(&desc, &buffer))
        return VK_ERROR_OUT_OF_DEVICE_MEMORY;
    // VUID-VkMemoryAllocateInfo-pNext-02387: the driver must see the image's
    // format in the buffer (not an external format).
    VkAndroidHardwareBufferFormatPropertiesANDROID format = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_FORMAT_PROPERTIES_ANDROID};
    VkAndroidHardwareBufferPropertiesANDROID props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID, .pNext = &format};
    struct appine_ahb_desc d;
    appine_ahb_describe(buffer, &d);
    if (ahb_properties(device, buffer, &props) != VK_SUCCESS || format.format != img->host_format ||
        !appine_dmabuf_matches(img, &d)) {
        AHardwareBuffer_release(buffer);
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    }
    img->ahb = buffer;
    img->size = props.allocationSize;
    img->memory_types = appine_dmabuf_image_memory_types(props.memoryTypeBits, mem);
    return VK_SUCCESS;
}

AHardwareBuffer *appine_dmabuf_allocate_buffer(uint64_t size) {
    if (!size || size > UINT32_MAX)
        return NULL;
    AHardwareBuffer_Desc desc = {.width = (uint32_t)size,
                                 .height = 1,
                                 .layers = 1,
                                 .format = AHARDWAREBUFFER_FORMAT_BLOB,
                                 .usage = appine_dmabuf_buffer_usage()};
    AHardwareBuffer *buffer;
    return AHardwareBuffer_allocate(&desc, &buffer) ? NULL : buffer;
}
