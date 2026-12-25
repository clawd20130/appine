#define VK_USE_PLATFORM_ANDROID_KHR
#include <android/hardware_buffer.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <vulkan/vulkan.h>
#include "virgl_resource.h"
#include "android_blob.h"

// The machine process maps coherent memory. The worker submits the guest's GPU commands.
struct gpu_mapper {
    VkInstance instance;
    VkDevice device;
    uint8_t uuid[VK_UUID_SIZE];
    uint32_t coherent_types;
};

void appine_mapper_destroy(struct gpu_mapper *m) {
    if (m->device)
        vkDestroyDevice(m->device, NULL);
    if (m->instance)
        vkDestroyInstance(m->instance, NULL);
    free(m);
}

struct gpu_mapper *appine_mapper_create(const struct gpu_route *route) {
    struct gpu_mapper *m = calloc(1, sizeof(*m));
    if (!m)
        return NULL;
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1};
    VkInstanceCreateInfo instance = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO,
                                     .pApplicationInfo = &app};
    if (vkCreateInstance(&instance, NULL, &m->instance) != VK_SUCCESS)
        goto fail;
    uint32_t count = 0;
    if (vkEnumeratePhysicalDevices(m->instance, &count, NULL) != VK_SUCCESS || !count)
        goto fail;
    VkPhysicalDevice *gpus = calloc(count, sizeof(*gpus));
    if (!gpus)
        goto fail;
    if (vkEnumeratePhysicalDevices(m->instance, &count, gpus) == VK_SUCCESS) {
        for (uint32_t i = 0; i < count; i++) {
            VkPhysicalDeviceIDProperties id = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES};
            VkPhysicalDeviceProperties2 props = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2,
                                                 .pNext = &id};
            vkGetPhysicalDeviceProperties2(gpus[i], &props);
            if (props.properties.deviceType == VK_PHYSICAL_DEVICE_TYPE_CPU ||
                props.properties.apiVersion < VK_API_VERSION_1_1)
                continue;
            if (route && memcmp(id.deviceUUID, route->uuid, sizeof(id.deviceUUID)))
                continue;
            VkPhysicalDeviceMemoryProperties mem;
            vkGetPhysicalDeviceMemoryProperties(gpus[i], &mem);
            VkMemoryPropertyFlags needed =
                VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
            uint32_t coherent = 0;
            for (uint32_t j = 0; j < mem.memoryTypeCount && j < 32; j++)
                if ((mem.memoryTypes[j].propertyFlags & needed) == needed)
                    coherent |= 1u << j;
            if (!coherent)
                continue;
            if (route && (route->cpu_type >= 32 || !(coherent & (1u << route->cpu_type))))
                continue;
            float priority = 1;
            // Queue family zero exists on every physical device. This device submits
            // no work.
            VkDeviceQueueCreateInfo queue = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                             .queueCount = 1,
                                             .pQueuePriorities = &priority};
            const char *ext = VK_ANDROID_EXTERNAL_MEMORY_ANDROID_HARDWARE_BUFFER_EXTENSION_NAME;
            VkDeviceCreateInfo ci = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                                     .queueCreateInfoCount = 1,
                                     .pQueueCreateInfos = &queue,
                                     .enabledExtensionCount = 1,
                                     .ppEnabledExtensionNames = &ext};
            if (vkCreateDevice(gpus[i], &ci, NULL, &m->device) != VK_SUCCESS)
                continue;
            memcpy(m->uuid, id.deviceUUID, sizeof(m->uuid));
            m->coherent_types = coherent;
            break;
        }
    }
    free(gpus);
    if (m->device)
        return m;
fail:
    appine_mapper_destroy(m);
    return NULL;
}

static void *map_allocated_memory(VkDevice device, VkDeviceMemory *memory, uint64_t size) {
    void *base;
    if (vkMapMemory(device, *memory, 0, size, 0, &base) == VK_SUCCESS)
        return base;
    vkFreeMemory(device, *memory, NULL);
    *memory = VK_NULL_HANDLE;
    return NULL;
}

// Whether the blob a forward route exports can be mapped here.
static bool mappable(const struct gpu_mapper *m, uint64_t size, const uint8_t uuid[16], uint32_t index,
                     uint64_t allocation) {
    return !memcmp(uuid, m->uuid, 16) && index < 32 && (m->coherent_types & (1u << index)) && allocation >= size;
}

// Extracts a mmap-able gralloc dma-buf fd from an AHardwareBuffer using only public NDK API
// (`AHardwareBuffer_sendHandleToUnixSocket` over a local socketpair) so the native execution
// backend can `mmap(MAP_SHARED)` coherent Venus GPU memory across processes.
int appine_ahb_extract_dmabuf_fd(AHardwareBuffer *buffer, uint64_t size) {
    if (!buffer || size == 0)
        return -1;
    long sc_page = sysconf(_SC_PAGESIZE);
    size_t probe_len = sc_page >= 4096 ? (size_t)sc_page : 4096u;
    uint64_t rem = size % probe_len;
    if (rem != 0 && size > UINT64_MAX - (probe_len - rem))
        return -1;
    uint64_t min_len = rem != 0 ? size + (probe_len - rem) : size;

    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sv) != 0)
        return -1;
    int send_rc = AHardwareBuffer_sendHandleToUnixSocket(buffer, sv[0]);
    close(sv[0]);
    if (send_rc != 0) {
        close(sv[1]);
        return -1;
    }

    char dbuf[512];
    union {
        struct cmsghdr align;
        char buf[CMSG_SPACE(sizeof(int) * 16)];
    } cbuf;
    memset(&cbuf, 0, sizeof(cbuf));
    struct iovec iov = {.iov_base = dbuf, .iov_len = sizeof(dbuf)};
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cbuf.buf,
        .msg_controllen = sizeof(cbuf.buf),
    };
    ssize_t n;
    do {
        n = recvmsg(sv[1], &msg, MSG_CMSG_CLOEXEC);
    } while (n < 0 && errno == EINTR);
    close(sv[1]);
    if (n < 0)
        return -1;

    // On EOF or truncated control data, drain and close any received fds without using them.
    bool reject = (n == 0) || ((msg.msg_flags & MSG_CTRUNC) != 0);
    const unsigned char *cbuf_start = (const unsigned char *)cbuf.buf;
    size_t ctrl_len = msg.msg_controllen <= sizeof(cbuf.buf) ? msg.msg_controllen : sizeof(cbuf.buf);
    msg.msg_controllen = ctrl_len;
    const unsigned char *cbuf_end = cbuf_start + ctrl_len;

    int chosen = -1;
    uint64_t chosen_len = UINT64_MAX;
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
        if (cm->cmsg_level != SOL_SOCKET || cm->cmsg_type != SCM_RIGHTS)
            continue;
        if (cm->cmsg_len < CMSG_LEN(0))
            continue;
        const unsigned char *data = (const unsigned char *)CMSG_DATA(cm);
        if (data < cbuf_start || data > cbuf_end)
            continue;
        size_t payload = cm->cmsg_len - CMSG_LEN(0);
        size_t avail = (size_t)(cbuf_end - data);
        if (payload > avail)
            payload = avail;
        size_t cnt = payload / sizeof(int);
        for (size_t i = 0; i < cnt; i++) {
            int fd = -1;
            memcpy(&fd, data + i * sizeof(int), sizeof(int));
            if (fd < 0)
                continue;
            if (reject) {
                close(fd);
                continue;
            }
            off_t len = lseek(fd, 0, SEEK_END);
            // Require backing size to cover the host-page-aligned mapping length; when gralloc
            // sends multiple fds (e.g. data + metadata), prefer the closest match >= min_len
            // (breaking ties in favor of the earlier handle fd).
            if (len >= 0 && (uint64_t)len >= size && (uint64_t)len >= min_len &&
                (chosen < 0 || (uint64_t)len < chosen_len)) {
                void *probe = mmap(NULL, probe_len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
                if (probe != MAP_FAILED) {
                    munmap(probe, probe_len);
                    if (chosen >= 0)
                        close(chosen);
                    chosen = fd;
                    chosen_len = (uint64_t)len;
                    continue;
                }
            }
            close(fd);
        }
    }
    return chosen;
}

int appine_gpu_export_dmabuf_fd(struct gpu_mapper *m, VkDeviceMemory memory, uint64_t size) {
    if (!m || !m->device || !memory || size == 0)
        return -1;
    PFN_vkGetMemoryAndroidHardwareBufferANDROID get =
        (PFN_vkGetMemoryAndroidHardwareBufferANDROID)vkGetDeviceProcAddr(
            m->device, "vkGetMemoryAndroidHardwareBufferANDROID");
    if (!get)
        return -1;
    VkMemoryGetAndroidHardwareBufferInfoANDROID info = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_GET_ANDROID_HARDWARE_BUFFER_INFO_ANDROID,
        .memory = memory,
    };
    AHardwareBuffer *buffer = NULL;
    if (get(m->device, &info, &buffer) != VK_SUCCESS || !buffer)
        return -1;
    int fd = appine_ahb_extract_dmabuf_fd(buffer, size);
    AHardwareBuffer_release(buffer);
    return fd;
}

// Imports and maps a BLOB AHB. Consumes the caller's reference.
static void *map_blob(struct gpu_mapper *m, AHardwareBuffer *buffer, uint64_t size, uint32_t index,
                      VkDeviceMemory *memory, int *out_fd) {
    if (out_fd)
        *out_fd = -1;
    AHardwareBuffer_Desc desc;
    AHardwareBuffer_describe(buffer, &desc);
    if (desc.format != AHARDWAREBUFFER_FORMAT_BLOB || desc.layers != 1 || desc.height != 1 ||
        desc.width < size) {
        AHardwareBuffer_release(buffer);
        return NULL;
    }
    int dmabuf_fd = out_fd ? appine_ahb_extract_dmabuf_fd(buffer, size) : -1;
    VkMemoryAllocateInfo alloc = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .allocationSize = size};
    if (appine_import_blob(m->device, buffer, index, &alloc, memory) != VK_SUCCESS) {
        if (dmabuf_fd >= 0)
            close(dmabuf_fd);
        return NULL;
    }
    void *base = map_allocated_memory(m->device, memory, size);
    if (!base) {
        if (dmabuf_fd >= 0)
            close(dmabuf_fd);
        return NULL;
    }
    if (out_fd)
        *out_fd = dmabuf_fd;
    return base;
}

// Receives the AHB a blob's socket carries (2 s timeout); NULL on failure.
AHardwareBuffer *appine_gpu_receive_ahb(int fd) {
    struct timeval timeout = {.tv_sec = 2};
    AHardwareBuffer *buffer;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) ||
        AHardwareBuffer_recvHandleFromUnixSocket(fd, &buffer))
        return NULL;
    return buffer;
}

// Like appine_gpu_map for a shareable blob whose AHB the caller already
// received (and keeps).
void *appine_gpu_map_ahb(struct gpu_mapper *m, AHardwareBuffer *buffer, uint64_t size, const uint8_t uuid[16],
                         uint32_t index, uint64_t allocation, VkDeviceMemory *memory, int *out_fd) {
    *memory = VK_NULL_HANDLE;
    if (out_fd)
        *out_fd = -1;
    if (!mappable(m, size, uuid, index, allocation))
        return NULL;
    AHardwareBuffer_acquire(buffer);
    return map_blob(m, buffer, size, index, memory, out_fd);
}

void *appine_gpu_map(struct gpu_mapper *m, int fd, uint64_t blob, uint64_t size, int type,
                     const uint8_t uuid[16], uint32_t index, uint64_t allocation, VkDeviceMemory *memory,
                     int *out_fd) {
    *memory = VK_NULL_HANDLE;
    if (out_fd)
        *out_fd = -1;
    if (!blob && type == VIRGL_RESOURCE_FD_SHM) {
        struct stat st;
        int seals = F_SEAL_SHRINK | F_SEAL_GROW;
        // A producer may already have sealed the file. Check the final seal set
        // before trusting st_size or installing pages in the guest MMU.
        (void)fcntl(fd, F_ADD_SEALS, seals);
        int current = fcntl(fd, F_GET_SEALS);
        if (current < 0 || (current & seals) != seals || fstat(fd, &st) || !S_ISREG(st.st_mode) ||
            st.st_size < 0 || (uint64_t)st.st_size != size)
            return NULL;
        void *base = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (base == MAP_FAILED)
            return NULL;
        if (out_fd) {
            long sc_page = sysconf(_SC_PAGESIZE);
            uint64_t host_page = sc_page >= 4096 ? (uint64_t)sc_page : 4096u;
            if (size >= host_page && (size % host_page) == 0)
                *out_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
        }
        return base;
    }
    if (!blob || type != VIRGL_RESOURCE_FD_OPAQUE || !mappable(m, size, uuid, index, allocation))
        return NULL;
    AHardwareBuffer *buffer = appine_gpu_receive_ahb(fd);
    return buffer ? map_blob(m, buffer, size, index, memory, out_fd) : NULL;
}

void appine_gpu_unmap(struct gpu_mapper *m, VkDeviceMemory memory, void *base, size_t size) {
    if (memory) {
        vkUnmapMemory(m->device, memory);
        vkFreeMemory(m->device, memory, NULL);
    } else {
        munmap(base, size);
    }
}

void *appine_gpu_allocate_export(struct gpu_mapper *m, const struct gpu_route *route, uint64_t size,
                                 VkDeviceMemory *memory) {
    const uint64_t page = (uint64_t)getpagesize();
    if (!size || size > UINT32_MAX || size % page || route->cpu_type >= 32 ||
        memcmp(m->uuid, route->uuid, sizeof(m->uuid)) || !(m->coherent_types & (1u << route->cpu_type)))
        return NULL;
    VkExportMemoryAllocateInfo export = {
        .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
        .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID};
    VkMemoryAllocateInfo alloc = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                  .pNext = &export,
                                  .allocationSize = size,
                                  .memoryTypeIndex = route->cpu_type};
    if (vkAllocateMemory(m->device, &alloc, NULL, memory) != VK_SUCCESS)
        return NULL;
    return map_allocated_memory(m->device, memory, size);
}

int appine_gpu_send_export(struct gpu_mapper *m, VkDeviceMemory memory, int fd) {
    return appine_send_blob(fd, m->device, memory);
}
