#define VK_USE_PLATFORM_ANDROID_KHR
#include <android/hardware_buffer.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include "android_blob.h"
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

// A socket carrying an AHardwareBuffer preserves gralloc's metadata and every
// fd in its native handle. The receiver imports it on the same physical device.
int appine_send_blob(int fd, VkDevice device, VkDeviceMemory memory) {
    PFN_vkGetMemoryAndroidHardwareBufferANDROID get =
        (PFN_vkGetMemoryAndroidHardwareBufferANDROID)vkGetDeviceProcAddr(
            device, "vkGetMemoryAndroidHardwareBufferANDROID");
    VkMemoryGetAndroidHardwareBufferInfoANDROID info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_GET_ANDROID_HARDWARE_BUFFER_INFO_ANDROID, .memory = memory};
    AHardwareBuffer *buffer;
    if (!get || get(device, &info, &buffer) != VK_SUCCESS)
        return -1;
    int result = AHardwareBuffer_sendHandleToUnixSocket(buffer, fd);
    AHardwareBuffer_release(buffer);
    return result;
}

int appine_export_android_blob(VkDevice device, VkDeviceMemory memory) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair))
        return -1;
    int result = appine_send_blob(pair[0], device, memory);
    close(pair[0]);
    if (!result)
        return pair[1];
    close(pair[1]);
    return -1;
}

static bool send_request(struct appine_allocator *allocator, uint64_t id, uint64_t size) {
    struct cpu_blob_request req = {.id = id, .size = size};
    return TEMP_FAILURE_RETRY(send(allocator->fd, &req, sizeof(req), MSG_NOSIGNAL)) == sizeof(req);
}

AHardwareBuffer *appine_request_blob(struct appine_allocator *allocator, uint64_t id, uint64_t size) {
    pthread_mutex_lock(&allocator->lock);
    AHardwareBuffer *buffer = NULL;
    uint8_t ready;
    if (!send_request(allocator, id, size) || TEMP_FAILURE_RETRY(recv(allocator->fd, &ready, 1, 0)) != 1 ||
        (ready && AHardwareBuffer_recvHandleFromUnixSocket(allocator->fd, &buffer))) {
        shutdown(allocator->fd, SHUT_RDWR);
    }
    pthread_mutex_unlock(&allocator->lock);
    return buffer;
}

void appine_release_blob(struct appine_allocator *allocator, uint64_t id) {
    pthread_mutex_lock(&allocator->lock);
    if (!send_request(allocator, id, 0))
        shutdown(allocator->fd, SHUT_RDWR);
    pthread_mutex_unlock(&allocator->lock);
}

VkResult appine_import_blob(VkDevice device, AHardwareBuffer *buffer, uint32_t index,
                            const VkMemoryAllocateInfo *info, VkDeviceMemory *memory) {
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID get =
        (PFN_vkGetAndroidHardwareBufferPropertiesANDROID)vkGetDeviceProcAddr(
            device, "vkGetAndroidHardwareBufferPropertiesANDROID");
    VkAndroidHardwareBufferPropertiesANDROID props = {
        .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID};
    VkResult result = VK_ERROR_INVALID_EXTERNAL_HANDLE;
    if (index < 32 && get && get(device, buffer, &props) == VK_SUCCESS &&
        props.allocationSize >= info->allocationSize && (props.memoryTypeBits & (1u << index))) {
        VkImportAndroidHardwareBufferInfoANDROID import = {
            .sType = VK_STRUCTURE_TYPE_IMPORT_ANDROID_HARDWARE_BUFFER_INFO_ANDROID,
            .pNext = info->pNext,
            .buffer = buffer};
        VkMemoryAllocateInfo alloc = *info;
        alloc.pNext = &import;
        alloc.allocationSize = props.allocationSize;
        alloc.memoryTypeIndex = index;
        result = vkAllocateMemory(device, &alloc, NULL, memory);
    }
    AHardwareBuffer_release(buffer);
    return result;
}

uint32_t appine_probe_ahb_blob_memory_types(
    VkPhysicalDevice physical_device,
    PFN_vkGetPhysicalDeviceQueueFamilyProperties get_queue_families,
    PFN_vkCreateDevice create_device,
    PFN_vkGetDeviceProcAddr get_device_proc_addr) {
    if (!physical_device || !get_queue_families || !create_device || !get_device_proc_addr)
        return 0;

    uint32_t family_count = 0;
    get_queue_families(physical_device, &family_count, NULL);
    if (!family_count)
        return 0;

    VkQueueFamilyProperties *families = calloc(family_count, sizeof(*families));
    if (!families)
        return 0;
    get_queue_families(physical_device, &family_count, families);
    uint32_t family = 0;
    bool has_queue = false;
    for (uint32_t i = 0; i < family_count; i++) {
        if (families[i].queueCount > 0) {
            family = i;
            has_queue = true;
            break;
        }
    }
    free(families);
    if (!has_queue)
        return 0;

    const float priority = 1.0f;
    const char *const ext = "VK_ANDROID_external_memory_android_hardware_buffer";
    const VkDeviceQueueCreateInfo qci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
        .queueFamilyIndex = family,
        .queueCount = 1,
        .pQueuePriorities = &priority,
    };
    const VkDeviceCreateInfo dci = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
        .queueCreateInfoCount = 1,
        .pQueueCreateInfos = &qci,
        .enabledExtensionCount = 1,
        .ppEnabledExtensionNames = &ext,
    };
    VkDevice device = VK_NULL_HANDLE;
    if (create_device(physical_device, &dci, NULL, &device) != VK_SUCCESS || device == VK_NULL_HANDLE)
        return 0;

    uint32_t types = 0;
    PFN_vkGetAndroidHardwareBufferPropertiesANDROID get_props =
        (PFN_vkGetAndroidHardwareBufferPropertiesANDROID)get_device_proc_addr(
            device, "vkGetAndroidHardwareBufferPropertiesANDROID");
    PFN_vkDestroyDevice destroy_device =
        (PFN_vkDestroyDevice)get_device_proc_addr(device, "vkDestroyDevice");

    if (get_props) {
        const long page = sysconf(_SC_PAGESIZE);
        const uint32_t size = (page > 0 && page <= UINT32_MAX) ? (uint32_t)page : 4096u;
        const AHardwareBuffer_Desc desc = {
            .width = size,
            .height = 1,
            .layers = 1,
            .format = AHARDWAREBUFFER_FORMAT_BLOB,
            .usage = AHARDWAREBUFFER_USAGE_GPU_DATA_BUFFER | AHARDWAREBUFFER_USAGE_CPU_READ_OFTEN |
                     AHARDWAREBUFFER_USAGE_CPU_WRITE_OFTEN,
        };
        AHardwareBuffer *buffer = NULL;
        if (AHardwareBuffer_allocate(&desc, &buffer) == 0 && buffer) {
            VkAndroidHardwareBufferPropertiesANDROID props = {
                .sType = VK_STRUCTURE_TYPE_ANDROID_HARDWARE_BUFFER_PROPERTIES_ANDROID,
            };
            if (get_props(device, buffer, &props) == VK_SUCCESS)
                types = props.memoryTypeBits;
            AHardwareBuffer_release(buffer);
        }
    }

    if (destroy_device)
        destroy_device(device, NULL);
    return types;
}
