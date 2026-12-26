// Drives the Venus decoder as the guest would (dispatch calls with decoded
// arguments) against fake_host.c and prints what the guest would see, with the
// host calls in between. tests/run builds it with the base patches and with
// dmabuf.patch: with the dma-buf switch off the two outputs must be equal.
// With it on, the emulation's own scenarios run too and must pass their checks.
//
// Usage: decoder_test [absent|<GPU_OPEN dmabuf value>]
#include <android/hardware_buffer.h>
#include "fake_host.h"
#include "transport.h"
#include "vkr_context.h"
#include "vkr_device_memory.h"
#include "vkr_physical_device.h"
#include "vkr_renderer.h"
#include "android_blob.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define AHB_HANDLE VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID
#define DMA_BUF VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT
#define OPAQUE_FD VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT

static struct vkr_context *ctx;
static int failures;
#define EXPECT(cond)                                                                                           \
    do {                                                                                                       \
        if (!(cond)) {                                                                                         \
            failures++;                                                                                        \
            printf("CHECK FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);                                    \
        }                                                                                                      \
    } while (0)
static VkPhysicalDevice physical_device;
static VkDevice device;

static void logger(enum virgl_log_level_flags level, const char *msg, void *data) {
    (void)level;
    (void)data;
    // Not part of the compared output: the switch's line exists only with
    // dmabuf.patch.
    fprintf(stderr, "log: %s\n", msg);
}

static void retire(uint32_t ctx_id, uint32_t ring, uint64_t fence) {
    (void)ctx_id;
    (void)ring;
    (void)fence;
}

static void *object(vkr_object_id id) {
    void *obj = vkr_context_get_object(ctx, id);
    if (!obj) {
        printf("FATAL: no object %llu\n", (unsigned long long)id);
        fflush(stdout);
        _exit(1);
    }
    return obj;
}

#define DISPATCH(name, ...)                                                                                    \
    do {                                                                                                       \
        struct vn_command_##name args_ = {__VA_ARGS__};                                                        \
        ctx->dispatch.dispatch_##name(&ctx->dispatch, &args_);                                                 \
        last_ret = args_.ret;                                                                                  \
    } while (0)
#define DISPATCH_VOID(name, ...)                                                                               \
    do {                                                                                                       \
        struct vn_command_##name args_ = {__VA_ARGS__};                                                        \
        ctx->dispatch.dispatch_##name(&ctx->dispatch, &args_);                                                 \
    } while (0)
static VkResult last_ret;

// A created dispatchable handle as the decoder decodes it: the id itself, or a
// pointer to it where handles are narrower than ids.
static void *new_handle(vkr_object_id *storage, vkr_object_id id, VkObjectType type) {
    void *handle = storage;
    vkr_cs_handle_store_id(&handle, id, type);
    return handle;
}

static void setup(void) {
    printf("== vkCreateInstance\n");
    VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_3};
    VkInstanceCreateInfo info = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
    vkr_object_id storage;
    VkInstance instance_temp = new_handle(&storage, 1, VK_OBJECT_TYPE_INSTANCE);
    DISPATCH(vkCreateInstance, .pCreateInfo = &info, .pInstance = &instance_temp);
    printf("ret=%d\n", last_ret);
    // The context keeps its instance outside the object table.
    VkInstance instance = (VkInstance)ctx->instance;

    printf("== vkEnumeratePhysicalDevices\n");
    uint32_t count = 0;
    DISPATCH(vkEnumeratePhysicalDevices, .instance = instance, .pPhysicalDeviceCount = &count);
    printf("ret=%d count=%u\n", last_ret, count);
    VkPhysicalDevice gpu_temp = new_handle(&storage, 2, VK_OBJECT_TYPE_PHYSICAL_DEVICE);
    count = 1;
    DISPATCH(vkEnumeratePhysicalDevices, .instance = instance, .pPhysicalDeviceCount = &count,
             .pPhysicalDevices = &gpu_temp);
    printf("ret=%d count=%u\n", last_ret, count);
    physical_device = object(2);
}

static void extensions(void) {
    printf("== vkEnumerateDeviceExtensionProperties\n");
    uint32_t count = 0;
    DISPATCH(vkEnumerateDeviceExtensionProperties, .physicalDevice = physical_device, .pPropertyCount = &count);
    VkExtensionProperties props[256];
    if (count > 256)
        count = 256;
    DISPATCH(vkEnumerateDeviceExtensionProperties, .physicalDevice = physical_device, .pPropertyCount = &count,
             .pProperties = props);
    printf("ret=%d count=%u\n", last_ret, count);
    for (uint32_t i = 0; i < count; i++)
        printf("  %s %u\n", props[i].extensionName, props[i].specVersion);
}

static void print_memory_properties(const VkPhysicalDeviceMemoryProperties *p) {
    for (uint32_t i = 0; i < p->memoryTypeCount; i++)
        printf("  type %u: flags=0x%x heap=%u\n", i, p->memoryTypes[i].propertyFlags, p->memoryTypes[i].heapIndex);
    for (uint32_t i = 0; i < p->memoryHeapCount; i++)
        printf("  heap %u: size=%llu flags=0x%x\n", i, (unsigned long long)p->memoryHeaps[i].size,
               p->memoryHeaps[i].flags);
}

static void memory_properties(void) {
    printf("== vkGetPhysicalDeviceMemoryProperties\n");
    VkPhysicalDeviceMemoryProperties p1;
    memset(&p1, 0, sizeof(p1));
    DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties, .physicalDevice = physical_device, .pMemoryProperties = &p1);
    print_memory_properties(&p1);
    printf("== vkGetPhysicalDeviceMemoryProperties2\n");
    VkPhysicalDeviceMemoryProperties2 p2 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2};
    DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties2, .physicalDevice = physical_device, .pMemoryProperties = &p2);
    print_memory_properties(&p2.memoryProperties);
}

static void print_external(const VkExternalMemoryProperties *e) {
    printf("  external features=0x%x export=0x%x compatible=0x%x\n", e->externalMemoryFeatures,
           e->exportFromImportedHandleTypes, e->compatibleHandleTypes);
}

static void image_format(VkImageTiling tiling, VkExternalMemoryHandleTypeFlagBits handle, bool modifier) {
    printf("== vkGetPhysicalDeviceImageFormatProperties2 R8G8B8A8_UNORM tiling=%d handleType=0x%x modifier=%d\n",
           tiling, handle, modifier);
    VkPhysicalDeviceImageDrmFormatModifierInfoEXT modifier_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT,
        .drmFormatModifier = 0,
        .sharingMode = VK_SHARING_MODE_EXCLUSIVE,
    };
    VkPhysicalDeviceExternalImageFormatInfo external_info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO,
        .pNext = modifier ? &modifier_info : NULL,
        .handleType = handle,
    };
    VkPhysicalDeviceImageFormatInfo2 info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2,
        .pNext = handle ? (void *)&external_info : modifier ? (void *)&modifier_info : NULL,
        .format = VK_FORMAT_R8G8B8A8_UNORM,
        .type = VK_IMAGE_TYPE_2D,
        .tiling = tiling,
        .usage = VK_IMAGE_USAGE_SAMPLED_BIT | VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT,
    };
    VkExternalImageFormatProperties external = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES};
    VkImageFormatProperties2 props = {.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2,
                                      .pNext = handle ? &external : NULL};
    DISPATCH(vkGetPhysicalDeviceImageFormatProperties2, .physicalDevice = physical_device,
             .pImageFormatInfo = &info, .pImageFormatProperties = &props);
    const VkImageFormatProperties *p = &props.imageFormatProperties;
    printf("ret=%d extent=%ux%ux%u mips=%u layers=%u samples=0x%x maxResourceSize=%llu\n", last_ret,
           p->maxExtent.width, p->maxExtent.height, p->maxExtent.depth, p->maxMipLevels, p->maxArrayLayers,
           p->sampleCounts, (unsigned long long)p->maxResourceSize);
    if (handle)
        print_external(&external.externalMemoryProperties);
}

// list: chain VkDrmFormatModifierPropertiesListEXT, as a guest with the
// modifier extension does.
static void format_properties(bool list) {
    printf("== vkGetPhysicalDeviceFormatProperties2 R8G8B8A8_UNORM list=%d\n", list);
    VkDrmFormatModifierPropertiesListEXT modifiers = {
        .sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT};
    VkFormatProperties2 props = {.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, .pNext = list ? &modifiers : NULL};
    DISPATCH_VOID(vkGetPhysicalDeviceFormatProperties2, .physicalDevice = physical_device,
                  .format = VK_FORMAT_R8G8B8A8_UNORM, .pFormatProperties = &props);
    printf("  linear=0x%x optimal=0x%x buffer=0x%x modifiers=%u\n", props.formatProperties.linearTilingFeatures,
           props.formatProperties.optimalTilingFeatures, props.formatProperties.bufferFeatures,
           modifiers.drmFormatModifierCount);
}

static void external_buffer(VkExternalMemoryHandleTypeFlagBits handle) {
    printf("== vkGetPhysicalDeviceExternalBufferProperties handleType=0x%x\n", handle);
    VkPhysicalDeviceExternalBufferInfo info = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO,
        .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT | VK_BUFFER_USAGE_TRANSFER_DST_BIT |
                 VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
        .handleType = handle,
    };
    VkExternalBufferProperties props = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES};
    DISPATCH_VOID(vkGetPhysicalDeviceExternalBufferProperties, .physicalDevice = physical_device,
                  .pExternalBufferInfo = &info, .pExternalBufferProperties = &props);
    print_external(&props.externalMemoryProperties);
}

// on: the guest enables the extensions it was offered.
static void create_device(bool on) {
    printf("== vkCreateDevice\n");
    const char *const emulated[] = {"VK_EXT_external_memory_dma_buf", "VK_EXT_image_drm_format_modifier"};
    const float priority = 1.0f;
    VkDeviceQueueCreateInfo queue = {.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO,
                                     .queueFamilyIndex = 0,
                                     .queueCount = 1,
                                     .pQueuePriorities = &priority};
    VkDeviceCreateInfo info = {.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO,
                               .queueCreateInfoCount = 1,
                               .pQueueCreateInfos = &queue,
                               .enabledExtensionCount = on ? 2 : 0,
                               .ppEnabledExtensionNames = emulated};
    vkr_object_id storage;
    VkDevice device_temp = new_handle(&storage, 3, VK_OBJECT_TYPE_DEVICE);
    DISPATCH(vkCreateDevice, .physicalDevice = physical_device, .pCreateInfo = &info, .pDevice = &device_temp);
    printf("ret=%d\n", last_ret);
    device = object(3);
}

static VkDeviceMemory memory_handle(vkr_object_id id) {
    return (VkDeviceMemory)object(id);
}

// Allocates memory id, dedicated to image if that is not 0; export and resource
// are 0 for none.
static bool allocate_dedicated(vkr_object_id id, uint32_t type, VkDeviceSize size,
                               VkExternalMemoryHandleTypeFlags export, uint32_t resource, bool has_resource,
                               vkr_object_id image) {
    printf("== vkAllocateMemory id=%llu type=%u size=%llu export=0x%x resource=%s%u", (unsigned long long)id, type,
           (unsigned long long)size, export, has_resource ? "" : "none/", resource);
    if (image)
        printf(" image=%llu", (unsigned long long)image);
    printf("\n");
    VkMemoryDedicatedAllocateInfo dedicated = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                                               .image = image ? (VkImage)object(image) : VK_NULL_HANDLE};
    VkImportMemoryResourceInfoMESA import = {.sType = VK_STRUCTURE_TYPE_IMPORT_MEMORY_RESOURCE_INFO_MESA,
                                             .pNext = image ? &dedicated : NULL,
                                             .resourceId = resource};
    void *tail = has_resource ? (void *)&import : image ? (void *)&dedicated : NULL;
    VkExportMemoryAllocateInfo export_info = {.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
                                              .pNext = tail,
                                              .handleTypes = export};
    VkMemoryAllocateInfo info = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                 .pNext = export ? (void *)&export_info : tail,
                                 .allocationSize = size,
                                 .memoryTypeIndex = type};
    VkDeviceMemory temp = (VkDeviceMemory)(uintptr_t)id;
    DISPATCH(vkAllocateMemory, .device = device, .pAllocateInfo = &info, .pMemory = &temp);
    printf("ret=%d\n", last_ret);
    if (last_ret != VK_SUCCESS)
        return false;
    struct vkr_device_memory *mem = object(id);
    printf("  allocation_size=%llu memory_type_index=%u property_flags=0x%x\n",
           (unsigned long long)mem->allocation_size, mem->memory_type_index, mem->property_flags);
    return true;
}

static bool allocate(vkr_object_id id, uint32_t type, VkDeviceSize size, VkExternalMemoryHandleTypeFlags export,
                     uint32_t resource, bool has_resource) {
    return allocate_dedicated(id, type, size, export, resource, has_resource, 0);
}

static void free_memory(vkr_object_id id) {
    printf("== vkFreeMemory id=%llu\n", (unsigned long long)id);
    DISPATCH_VOID(vkFreeMemory, .device = device, .memory = memory_handle(id));
}

#ifdef APPINE_DMABUF_PATCH
// vkFreeMemory as the guest encodes it, through the decoder, whose lookup of
// an unknown memory is fatal to the context. True if the context survives.
static bool decode_free_memory(vkr_object_id id) {
    printf("== decoded vkFreeMemory id=%llu\n", (unsigned long long)id);
    // Command type and flags, then the ids of the device (create_device's 3)
    // and the memory, then a NULL pAllocator.
    const uint32_t cmd[] = {VK_COMMAND_TYPE_vkFreeMemory_EXT, 0, 3, 0, (uint32_t)id, (uint32_t)(id >> 32), 0, 0};
    const bool ok = vkr_context_submit_cmd(ctx, cmd, sizeof(cmd));
    printf("ok=%d fatal=%d\n", ok, ctx->cs_fatal_error);
    return ok && !ctx->cs_fatal_error;
}
#endif

static const char *fd_type(enum virgl_resource_fd_type type) {
    switch (type) {
    case VIRGL_RESOURCE_FD_SHM: return "SHM";
    case VIRGL_RESOURCE_FD_DMABUF: return "DMABUF";
    case VIRGL_RESOURCE_FD_OPAQUE: return "OPAQUE";
    case VIRGL_RESOURCE_OPAQUE_HANDLE: return "OPAQUE_HANDLE";
    default: return "INVALID";
    }
}

// vkr_context_create_resource, as GPU_CREATE runs it.
static bool export_blob(uint32_t res_id, vkr_object_id mem_id, uint64_t size, uint32_t flags) {
    printf("== create resource %u from memory %llu size=%llu flags=0x%x\n", res_id, (unsigned long long)mem_id,
           (unsigned long long)size, flags);
    struct virgl_context_blob blob;
    memset(&blob, 0, sizeof(blob));
    bool ok = vkr_context_create_resource(ctx, res_id, mem_id, size, flags, &blob);
    printf("ok=%d", ok);
    if (ok) {
        printf(" type=%s fd=%s map_info=0x%x", fd_type(blob.type), blob.u.fd >= 0 ? "valid" : "none",
               blob.map_info);
        if (blob.type == VIRGL_RESOURCE_FD_OPAQUE)
            printf(" allocation_size=%llu memory_type_index=%u uuid0=0x%x",
                   (unsigned long long)blob.vulkan_info.allocation_size, blob.vulkan_info.memory_type_index,
                   blob.vulkan_info.device_uuid[0]);
        if (blob.type != VIRGL_RESOURCE_OPAQUE_HANDLE && blob.u.fd >= 0)
            close(blob.u.fd);
    }
    printf("\n");
    return ok;
}

static void import_resource(uint32_t res_id, enum virgl_resource_fd_type type, uint64_t size) {
    printf("== import resource %u type=%s size=%llu\n", res_id, fd_type(type), (unsigned long long)size);
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    bool ok = vkr_context_import_resource(ctx, res_id, type, fd, size);
    printf("ok=%d\n", ok);
    if (!ok)
        close(fd);
}

static VkResult resource_properties_out(uint32_t res_id, uint32_t *types, uint64_t *alloc_size) {
    printf("== vkGetMemoryResourcePropertiesMESA resource=%u\n", res_id);
    VkMemoryResourceAllocationSizePropertiesMESA size = {
        .sType = VK_STRUCTURE_TYPE_MEMORY_RESOURCE_ALLOCATION_SIZE_PROPERTIES_MESA,
        .allocationSize = alloc_size ? *alloc_size : 0};
    VkMemoryResourcePropertiesMESA props = {.sType = VK_STRUCTURE_TYPE_MEMORY_RESOURCE_PROPERTIES_MESA,
                                            .pNext = &size,
                                            .memoryTypeBits = types ? *types : 0};
    DISPATCH(vkGetMemoryResourcePropertiesMESA, .device = device, .resourceId = res_id,
             .pMemoryResourceProperties = &props);
    printf("ret=%d memoryTypeBits=0x%x allocationSize=%llu\n", last_ret, props.memoryTypeBits,
           (unsigned long long)size.allocationSize);
    if (types)
        *types = props.memoryTypeBits;
    if (alloc_size)
        *alloc_size = size.allocationSize;
    return last_ret;
}

static VkResult resource_properties(uint32_t res_id) {
    return resource_properties_out(res_id, NULL, NULL);
}

static uint32_t host_visible_mask(const VkPhysicalDeviceMemoryProperties *p) {
    uint32_t mask = 0;
    for (uint32_t i = 0; i < p->memoryTypeCount && i < 32; i++)
        if (p->memoryTypes[i].propertyFlags & VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT)
            mask |= 1u << i;
    return mask;
}

// Tests AHB BLOB memory-type probing, HOST_VISIBLE filtering, fallback on probe
// failure or masks without coherent overlap, reverse-route mask restriction,
// and the vkAllocateMemory guard (runs in both base and dmabuf builds).
static void ahb_blob_memory_type_scenarios(void) {
    struct vkr_context *saved_ctx = ctx;
    VkPhysicalDevice saved_phys = physical_device;
    VkDevice saved_dev = device;

    EXPECT(appine_probe_ahb_blob_memory_types(VK_NULL_HANDLE, 0, NULL, NULL) == 0);

    // 1. Adreno 829 BLOB mask (0x12: types 1 and 4 only). Types 5, 6, 7 lose
    // HOST_VISIBLE | HOST_COHERENT | HOST_CACHED; only type 4 remains visible.
    printf("== ahb blob memory types: adreno 829 mask 0x12\n");
    fake_host_blob_memory_types(0x12);
    ctx = vkr_context_create(20, retire, 4, "ahb-mask");
    EXPECT(ctx != NULL);
    if (ctx) {
        setup();
        struct vkr_physical_device *phys = object(2);
        EXPECT(phys->appine_ahb_blob_memory_types == 0x12);
        VkPhysicalDeviceMemoryProperties p1 = {0};
        DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties, .physicalDevice = physical_device,
                      .pMemoryProperties = &p1);
        VkPhysicalDeviceMemoryProperties2 p2 = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_MEMORY_PROPERTIES_2};
        DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties2, .physicalDevice = physical_device,
                      .pMemoryProperties = &p2);
        EXPECT(host_visible_mask(&p1) == 0x10);
        EXPECT(memcmp(&p1, &p2.memoryProperties, sizeof(p1)) == 0);
        EXPECT(p1.memoryTypes[4].propertyFlags ==
               (VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                VK_MEMORY_PROPERTY_HOST_COHERENT_BIT));
        for (uint32_t i = 5; i <= 7; i++)
            EXPECT(p1.memoryTypes[i].propertyFlags == VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT);

        create_device(false);
        EXPECT(allocate(90, 4, 4096, 0, 0, false));
        EXPECT(fake_host_last_memory_type() == 4);
        EXPECT(export_blob(900, 90, 4096, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE));

        {
            VkBufferCreateInfo bci = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                      .size = 68,
                                      .usage = VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT};
            VkBuffer buf_temp = (VkBuffer)(uintptr_t)92;
            DISPATCH(vkCreateBuffer, .device = device, .pCreateInfo = &bci, .pBuffer = &buf_temp);
            EXPECT(last_ret == VK_SUCCESS);

            VkMemoryAllocateFlagsInfo alloc_flags = {
                .sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO,
                .flags = VK_MEMORY_ALLOCATE_DEVICE_ADDRESS_BIT,
            };
            VkMemoryDedicatedAllocateInfo dedicated_buf = {
                .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                .pNext = &alloc_flags,
                .buffer = (VkBuffer)object(92),
            };
            VkMemoryAllocateInfo alloc_info = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                               .pNext = &dedicated_buf,
                                               .allocationSize = 68,
                                               .memoryTypeIndex = 4};
            VkDeviceMemory mem_temp = (VkDeviceMemory)(uintptr_t)93;
            DISPATCH(vkAllocateMemory, .device = device, .pAllocateInfo = &alloc_info, .pMemory = &mem_temp);
            EXPECT(last_ret == VK_SUCCESS);
            EXPECT(!fake_host_last_alloc_had_dedicated());
            EXPECT(fake_host_last_alloc_had_flags());
            if (last_ret == VK_SUCCESS) {
                struct vkr_device_memory *mem = object(93);
                EXPECT(mem->android_blob);
                EXPECT(mem->allocation_size == (uint64_t)getpagesize());
                EXPECT(export_blob(901, 93, 68, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE));
                free_memory(93);
                vkr_context_destroy_resource(ctx, 901);
            }

            // Image-only dedicated allocation stays off android_blob and keeps its pNext node.
            VkImageCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                                     .imageType = VK_IMAGE_TYPE_2D,
                                     .format = VK_FORMAT_R8G8B8A8_UNORM,
                                     .extent = {16, 16, 1},
                                     .mipLevels = 1,
                                     .arrayLayers = 1,
                                     .samples = VK_SAMPLE_COUNT_1_BIT,
                                     .tiling = VK_IMAGE_TILING_LINEAR,
                                     .usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT};
            VkImage img_temp = (VkImage)(uintptr_t)94;
            DISPATCH(vkCreateImage, .device = device, .pCreateInfo = &ici, .pImage = &img_temp);
            EXPECT(last_ret == VK_SUCCESS);

            VkMemoryDedicatedAllocateInfo dedicated_img = {
                .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                .image = (VkImage)object(94),
            };
            VkMemoryAllocateInfo img_alloc = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                              .pNext = &dedicated_img,
                                              .allocationSize = 1024,
                                              .memoryTypeIndex = 4};
            VkDeviceMemory img_mem_temp = (VkDeviceMemory)(uintptr_t)95;
            DISPATCH(vkAllocateMemory, .device = device, .pAllocateInfo = &img_alloc, .pMemory = &img_mem_temp);
            EXPECT(last_ret == VK_SUCCESS);
            EXPECT(fake_host_last_alloc_had_dedicated());
            if (last_ret == VK_SUCCESS) {
                struct vkr_device_memory *mem = object(95);
                EXPECT(!mem->android_blob);
                free_memory(95);
            }

            // Full pNext scan: a buffer-only node before an image-only node still excludes android_blob.
            VkMemoryDedicatedAllocateInfo dedicated_img2 = {
                .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                .image = (VkImage)object(94),
            };
            VkMemoryDedicatedAllocateInfo dedicated_buf_head = {
                .sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                .pNext = &dedicated_img2,
                .buffer = (VkBuffer)object(92),
            };
            VkMemoryAllocateInfo mixed_alloc = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                                .pNext = &dedicated_buf_head,
                                                .allocationSize = 1024,
                                                .memoryTypeIndex = 4};
            VkDeviceMemory mixed_mem_temp = (VkDeviceMemory)(uintptr_t)96;
            DISPATCH(vkAllocateMemory, .device = device, .pAllocateInfo = &mixed_alloc,
                     .pMemory = &mixed_mem_temp);
            EXPECT(last_ret == VK_SUCCESS);
            EXPECT(fake_host_last_alloc_had_dedicated());
            if (last_ret == VK_SUCCESS) {
                struct vkr_device_memory *mem = object(96);
                EXPECT(!mem->android_blob);
                free_memory(96);
            }

            DISPATCH_VOID(vkDestroyImage, .device = device, .image = (VkImage)object(94));
            DISPATCH_VOID(vkDestroyBuffer, .device = device, .buffer = (VkBuffer)object(92));
        }

        // Defensive vkAllocateMemory guard rejects disallowed types before host allocation.
        const VkMemoryPropertyFlags orig_flags = phys->memory_properties.memoryTypes[5].propertyFlags;
        phys->memory_properties.memoryTypes[5].propertyFlags |=
            VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
        EXPECT(!allocate(91, 5, 4096, 0, 0, false));
        EXPECT(last_ret == VK_ERROR_OUT_OF_DEVICE_MEMORY);
        EXPECT(!vkr_context_get_object(ctx, 91));
        EXPECT(fake_host_last_memory_type() == 4);
        phys->memory_properties.memoryTypes[5].propertyFlags = orig_flags;

        free_memory(90);
        vkr_context_destroy_resource(ctx, 900);
        DISPATCH_VOID(vkDestroyDevice, .device = device);
        DISPATCH_VOID(vkDestroyInstance, .instance = (VkInstance)ctx->instance);
        vkr_context_destroy(ctx);
    }

    // 2. Disjoint mask (0x02), non-coherent-only host-visible mask (0x08, type 3),
    // and probe failures must keep all coherent host-visible types (0xf0) intact.
    const struct {
        const char *name;
        uint32_t blob_mask;
        int fail_alloc;
        int fail_props;
    } fallbacks[] = {
        {"disjoint mask 0x02", 0x02, 0, 0},
        {"non-coherent mask 0x08", 0x08, 0, 0},
        {"AHB allocate failure", 0x12, 1, 0},
        {"AHB properties failure", 0x12, 0, 1},
    };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); i++) {
        printf("== ahb blob memory types fallback: %s\n", fallbacks[i].name);
        fake_host_blob_memory_types(fallbacks[i].blob_mask);
        fake_host_fail_allocations(fallbacks[i].fail_alloc);
        fake_host_fail_ahb_properties(fallbacks[i].fail_props);
        ctx = vkr_context_create((uint32_t)(21 + i), retire, 4, "ahb-fb");
        EXPECT(ctx != NULL);
        if (!ctx)
            continue;
        setup();
        struct vkr_physical_device *phys = object(2);
        EXPECT(phys->appine_ahb_blob_memory_types == ~0u);
        VkPhysicalDeviceMemoryProperties p = {0};
        DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties, .physicalDevice = physical_device,
                      .pMemoryProperties = &p);
        EXPECT(host_visible_mask(&p) == 0xf0);
        DISPATCH_VOID(vkDestroyInstance, .instance = (VkInstance)ctx->instance);
        vkr_context_destroy(ctx);
    }

    // 3. Reverse route restricts appine_ahb_blob_memory_types to 1u << gpu_type.
    printf("== ahb blob memory types: reverse route\n");
    fake_host_blob_memory_types(0);
    fake_host_fail_allocations(0);
    fake_host_fail_ahb_properties(0);
    struct appine_allocator allocator = {.fd = -1, .route = {.cpu_type = 4, .gpu_type = 0}};
    for (uint32_t i = 0; i < VK_UUID_SIZE; i++)
        allocator.route.uuid[i] = (uint8_t)(0xa0 + i);
    ctx = vkr_context_create(25, retire, 4, "ahb-rev");
    EXPECT(ctx != NULL);
    if (ctx) {
        ctx->appine_allocator = &allocator;
        setup();
        struct vkr_physical_device *phys = object(2);
        EXPECT(phys->appine_ahb_blob_memory_types == (1u << 0));
        VkPhysicalDeviceMemoryProperties p = {0};
        DISPATCH_VOID(vkGetPhysicalDeviceMemoryProperties, .physicalDevice = physical_device,
                      .pMemoryProperties = &p);
        EXPECT(host_visible_mask(&p) == (1u << 0));
        DISPATCH_VOID(vkDestroyInstance, .instance = (VkInstance)ctx->instance);
        vkr_context_destroy(ctx);
    }

    fake_host_blob_memory_types(0);
    fake_host_fail_allocations(0);
    fake_host_fail_ahb_properties(0);
    ctx = saved_ctx;
    physical_device = saved_phys;
    device = saved_dev;
}

#ifdef APPINE_DMABUF_PATCH
static bool has_extension(const char *name) {
    uint32_t count = 0;
    DISPATCH(vkEnumerateDeviceExtensionProperties, .physicalDevice = physical_device, .pPropertyCount = &count);
    VkExtensionProperties props[256];
    if (count > 256)
        count = 256;
    DISPATCH(vkEnumerateDeviceExtensionProperties, .physicalDevice = physical_device, .pPropertyCount = &count,
             .pProperties = props);
    for (uint32_t i = 0; i < count; i++)
        if (!strcmp(props[i].extensionName, name))
            return true;
    return false;
}

// The guest's LINEAR modifier count for format.
static uint32_t linear_modifiers(VkFormat format) {
    printf("== vkGetPhysicalDeviceFormatProperties2 format=%d list=1\n", format);
    VkDrmFormatModifierPropertiesEXT entry = {0};
    VkDrmFormatModifierPropertiesListEXT modifiers = {
        .sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT,
        .drmFormatModifierCount = 1,
        .pDrmFormatModifierProperties = &entry};
    VkFormatProperties2 props = {.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, .pNext = &modifiers};
    DISPATCH_VOID(vkGetPhysicalDeviceFormatProperties2, .physicalDevice = physical_device, .format = format,
                  .pFormatProperties = &props);
    printf("  modifiers=%u modifier=0x%llx planes=%u features=0x%x\n", modifiers.drmFormatModifierCount,
           (unsigned long long)entry.drmFormatModifier, entry.drmFormatModifierPlaneCount,
           entry.drmFormatModifierTilingFeatures);
    return modifiers.drmFormatModifierCount == 1 && entry.drmFormatModifier == 0 &&
                   entry.drmFormatModifierPlaneCount == 1
               ? 1
               : 0;
}

static VkResult dispatch_modifier_image(vkr_object_id id, VkFormat format, const void *modifier_chain) {
    VkImageCreateInfo info = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                              .pNext = modifier_chain,
                              .imageType = VK_IMAGE_TYPE_2D,
                              .format = format,
                              .extent = {1080, 2400, 1},
                              .mipLevels = 1,
                              .arrayLayers = 1,
                              .samples = VK_SAMPLE_COUNT_1_BIT,
                              .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
                              .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT};
    VkImage temp = (VkImage)(uintptr_t)id;
    DISPATCH(vkCreateImage, .device = device, .pCreateInfo = &info, .pImage = &temp);
    printf("ret=%d\n", last_ret);
    return last_ret;
}

static void destroy_image(vkr_object_id id) {
    printf("== vkDestroyImage id=%llu\n", (unsigned long long)id);
    DISPATCH_VOID(vkDestroyImage, .device = device, .image = (VkImage)object(id));
}

// A WSI-style swapchain image: LINEAR from a modifier list, exportable as a
// dma-buf.
static VkResult create_modifier_image(vkr_object_id id, VkFormat format) {
    printf("== vkCreateImage id=%llu format=%d 1080x2400 tiling=DRM_FORMAT_MODIFIER\n", (unsigned long long)id,
           format);
    const uint64_t linear = 0;
    VkExternalMemoryImageCreateInfo external = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
                                                .handleTypes = DMA_BUF};
    VkImageDrmFormatModifierListCreateInfoEXT list = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT,
        .pNext = &external,
        .drmFormatModifierCount = 1,
        .pDrmFormatModifiers = &linear};
    return dispatch_modifier_image(id, format, &list);
}

static VkMemoryRequirements image_requirements(vkr_object_id id) {
    printf("== vkGetImageMemoryRequirements2 image=%llu\n", (unsigned long long)id);
    VkImageMemoryRequirementsInfo2 info = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_REQUIREMENTS_INFO_2,
                                           .image = (VkImage)object(id)};
    VkMemoryDedicatedRequirements dedicated = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS};
    VkMemoryRequirements2 reqs = {.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2, .pNext = &dedicated};
    DISPATCH_VOID(vkGetImageMemoryRequirements2, .device = device, .pInfo = &info, .pMemoryRequirements = &reqs);
    const VkMemoryRequirements *r = &reqs.memoryRequirements;
    printf("  size=%llu alignment=%llu memoryTypeBits=0x%x dedicated=%u\n", (unsigned long long)r->size,
           (unsigned long long)r->alignment, r->memoryTypeBits, dedicated.requiresDedicatedAllocation);
    EXPECT(dedicated.requiresDedicatedAllocation);
    return *r;
}

static uint32_t lowest_type(uint32_t bits) {
    uint32_t i = 0;
    while (i < 31 && !(bits & (1u << i)))
        i++;
    return i;
}

// An AHB of another context's guest dma-buf, as GPU_IMPORT hands it over.
static bool import_android(uint32_t res_id, uint32_t width, uint32_t height, uint32_t format, uint64_t size) {
    printf("== import android resource %u %ux%u format=0x%x size=%llu\n", res_id, width, height, format,
           (unsigned long long)size);
    AHardwareBuffer_Desc desc = {.width = width, .height = height, .layers = 1, .format = format};
    AHardwareBuffer *buffer;
    if (AHardwareBuffer_allocate(&desc, &buffer))
        return false;
    const bool ok = vkr_context_import_android_resource(ctx, res_id, buffer, size);
    printf("ok=%d\n", ok);
    return ok;
}

static VkResult create_explicit_modifier_image(vkr_object_id id, VkFormat format, VkDeviceSize row_pitch) {
    printf("== vkCreateImage id=%llu format=%d 1080x2400 tiling=DRM_FORMAT_MODIFIER explicit pitch=%llu\n",
           (unsigned long long)id, format, (unsigned long long)row_pitch);
    VkSubresourceLayout plane = {.offset = 0, .rowPitch = row_pitch};
    VkExternalMemoryImageCreateInfo external = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
                                                .handleTypes = DMA_BUF};
    VkImageDrmFormatModifierExplicitCreateInfoEXT explicit_info = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT,
        .pNext = &external,
        .drmFormatModifier = 0,
        .drmFormatModifierPlaneCount = 1,
        .pPlaneLayouts = &plane};
    return dispatch_modifier_image(id, format, &explicit_info);
}

// Tests dmabuf qualification on fresh contexts (reverse-route, Vulkan 1.1 with/without
// VK_KHR_image_format_list, and missing VK_KHR_external_memory_fd).
static void dmabuf_qualification_scenarios(void) {
    struct vkr_context *saved_ctx = ctx;
    VkPhysicalDevice saved_phys = physical_device;
    VkDevice saved_dev = device;

    const struct {
        const char *name;
        bool reverse;
        uint32_t api_version;
        bool has_memory_fd;
        bool has_image_format_list;
        bool expect_dmabuf;
        bool expect_device_format_list;
    } cases[] = {
        {"reverse-route", true, VK_API_VERSION_1_3, true, false, false, false},
        {"vk1.1 without image_format_list", false, VK_API_VERSION_1_1, true, false, false, false},
        {"vk1.1 with image_format_list", false, VK_API_VERSION_1_1, true, true, true, true},
        {"missing external_memory_fd", false, VK_API_VERSION_1_3, false, false, false, false},
    };
    struct appine_allocator allocator = {.fd = -1, .route = {.cpu_type = 4, .gpu_type = 0}};
    for (uint32_t i = 0; i < VK_UUID_SIZE; i++)
        allocator.route.uuid[i] = (uint8_t)(0xa0 + i);

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        printf("== qualification case: %s\n", cases[i].name);
        fake_host_set_caps(cases[i].api_version, cases[i].has_memory_fd, cases[i].has_image_format_list);
        ctx = vkr_context_create((uint32_t)(10 + i), retire, 4, "qual");
        EXPECT(ctx != NULL);
        if (!ctx)
            continue;
        ctx->appine_dmabuf = 1;
        if (cases[i].reverse)
            ctx->appine_allocator = &allocator;

        VkApplicationInfo app = {.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO,
                                 .apiVersion = cases[i].api_version};
        VkInstanceCreateInfo ici = {.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &app};
        vkr_object_id storage;
        VkInstance inst_temp = new_handle(&storage, 1, VK_OBJECT_TYPE_INSTANCE);
        DISPATCH(vkCreateInstance, .pCreateInfo = &ici, .pInstance = &inst_temp);
        EXPECT(last_ret == VK_SUCCESS);
        VkInstance inst = (VkInstance)ctx->instance;
        uint32_t count = 1;
        VkPhysicalDevice gpu_temp = new_handle(&storage, 2, VK_OBJECT_TYPE_PHYSICAL_DEVICE);
        DISPATCH(vkEnumeratePhysicalDevices, .instance = inst, .pPhysicalDeviceCount = &count,
                 .pPhysicalDevices = &gpu_temp);
        EXPECT(last_ret == VK_SUCCESS && count == 1);
        physical_device = object(2);
        EXPECT(has_extension("VK_EXT_external_memory_dma_buf") == cases[i].expect_dmabuf);
        EXPECT(has_extension("VK_EXT_image_drm_format_modifier") == cases[i].expect_dmabuf);

        if (cases[i].expect_device_format_list) {
            create_device(true);
            EXPECT(last_ret == VK_SUCCESS);
            EXPECT(fake_host_last_device_has_extension("VK_KHR_image_format_list"));
            DISPATCH_VOID(vkDestroyDevice, .device = device);
        }
        DISPATCH_VOID(vkDestroyInstance, .instance = inst);
        vkr_context_destroy(ctx);
    }

    fake_host_set_caps(VK_API_VERSION_1_3, true, false);
    ctx = saved_ctx;
    physical_device = saved_phys;
    device = saved_dev;
}

// The Wayland WSI offers B8G8R8A8_SRGB first; R8G8B8A8_SRGB too.
static void dmabuf_srgb_scenarios(vkr_object_id *id) {
    const VkFormat srgb[] = {VK_FORMAT_B8G8R8A8_SRGB, VK_FORMAT_R8G8B8A8_SRGB};
    const VkFormat unorm[] = {VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_R8G8B8A8_UNORM};
    for (size_t i = 0; i < 2; i++) {
        EXPECT(linear_modifiers(srgb[i]) == 1);
        const vkr_object_id image = 500 + i;
        EXPECT(create_modifier_image(image, srgb[i]) == VK_SUCCESS);
        // The host image has the AHB's UNORM format and SRGB views.
        const struct fake_host_image *host = fake_host_last_image();
        EXPECT(host->format == unorm[i] && (host->flags & VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT));
        EXPECT(host->view_count == 2 && host->views[0] == unorm[i] && host->views[1] == srgb[i]);

        printf("== vkGetImageDrmFormatModifierPropertiesEXT image=%llu\n", (unsigned long long)image);
        VkImageDrmFormatModifierPropertiesEXT modifier = {
            .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_PROPERTIES_EXT, .drmFormatModifier = 99};
        DISPATCH(vkGetImageDrmFormatModifierPropertiesEXT, .device = device, .image = (VkImage)object(image),
                 .pProperties = &modifier);
        printf("ret=%d modifier=0x%llx\n", last_ret, (unsigned long long)modifier.drmFormatModifier);
        EXPECT(last_ret == VK_SUCCESS && modifier.drmFormatModifier == 0);

        printf("== vkGetImageSubresourceLayout image=%llu plane 0\n", (unsigned long long)image);
        VkImageSubresource sub = {.aspectMask = VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT};
        VkSubresourceLayout layout = {0};
        DISPATCH_VOID(vkGetImageSubresourceLayout, .device = device, .image = (VkImage)object(image),
                      .pSubresource = &sub, .pLayout = &layout);
        printf("  offset=%llu rowPitch=%llu size=%llu\n", (unsigned long long)layout.offset,
               (unsigned long long)layout.rowPitch, (unsigned long long)layout.size);
        EXPECT(layout.offset == 0 && layout.rowPitch == 1088 * 4);

        // The image AHB's allocationSize is not whole pages; the guest's
        // allocation and blob are (the kernel refuses other blob sizes).
        const VkMemoryRequirements reqs = image_requirements(image);
        EXPECT(reqs.size % 4096 == 0);
        const vkr_object_id mem = (*id)++;
        if (!allocate_dedicated(mem, lowest_type(reqs.memoryTypeBits), reqs.size, DMA_BUF, 0, false, image)) {
            EXPECT(!"dedicated allocation");
            continue;
        }
        EXPECT(((struct vkr_device_memory *)object(mem))->allocation_size % 4096 != 0);
        const uint64_t pages = reqs.size;
        const uint32_t res = (uint32_t)(500 + 10 * i);
        EXPECT(!export_blob(res, mem, pages + 4096, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
        EXPECT(export_blob(res, mem, pages, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
        EXPECT(resource_properties(res) == VK_SUCCESS);
        // Another context imports the AHB through the resource.
        EXPECT(allocate_dedicated((*id)++, lowest_type(reqs.memoryTypeBits), reqs.size, 0, res, true, image));
    }
}

// Mappable blobs need a coherent type; cross-device blobs need a real dma-buf.
static void dmabuf_blob_flag_scenarios(vkr_object_id *id) {
    // The host's type 3 is visible and cached only, which android-blob.patch
    // already shows the guest as device-local; the emulation refuses it even when visible.
    const vkr_object_id cached = (*id)++;
    if (allocate(cached, 3, 65536, DMA_BUF, 0, false)) {
        EXPECT(!export_blob(520, cached, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE));
        struct vkr_device_memory *mem = object(cached);
        const VkMemoryPropertyFlags flags = mem->property_flags;
        mem->property_flags |= VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
        EXPECT(!export_blob(520, cached, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE));
        mem->property_flags = flags;
        EXPECT(export_blob(520, cached, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
    } else {
        EXPECT(!"type 3 allocation");
    }
    const vkr_object_id cross = (*id)++;
    if (allocate(cross, 4, 65536, DMA_BUF, 0, false)) {
        EXPECT(!export_blob(521, cross, 65536,
                            VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE | VIRGL_RENDERER_BLOB_FLAG_USE_CROSS_DEVICE));
        EXPECT(export_blob(521, cross, 65536,
                           VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE | VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
    } else {
        EXPECT(!"type 4 allocation");
    }
}

// Resources from another context's AHBs, explicit-modifier imports, and NULL handle guards.
static void dmabuf_android_import_scenarios(vkr_object_id *id) {
    // BLOBs up to their page-rounded size, and linear images at least as large as their pixel
    // bytes (including page-rounded props.allocationSize > stride*height*bpp).
    EXPECT(import_android(530, 65536, 1, AHARDWAREBUFFER_FORMAT_BLOB, 65536));
    uint32_t res_types = 0;
    uint64_t res_size = 0;
    EXPECT(resource_properties_out(530, &res_types, &res_size) == VK_SUCCESS);
    // BLOB AHBs keep their host-visible memory types.
    EXPECT(res_types == 0x3f8 && res_size == 65536);
    EXPECT(allocate((*id)++, 4, 65536, 0, 530, true));
    EXPECT(import_android(531, 4000, 1, AHARDWAREBUFFER_FORMAT_BLOB, 4096));
    EXPECT(!import_android(532, 4000, 1, AHARDWAREBUFFER_FORMAT_BLOB, 8192));
    EXPECT(!import_android(538, 65536, 1, AHARDWAREBUFFER_FORMAT_BLOB, 0));
    EXPECT(import_android(533, 1080, 2400, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, 1088ull * 2400 * 4));
    EXPECT(!import_android(534, 1080, 2400, 0x23 /* Y8Cb8Cr8_420 */, 4096));
    EXPECT(!import_android(530, 4096, 1, AHARDWAREBUFFER_FORMAT_BLOB, 4096));
    EXPECT(!import_android(536, 1080, 2400, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, 1088ull * 2400 * 4 - 4096));

    // Cross-context image AHB import using the exported image's page-rounded reqs.size
    // (1088*2400*4 + 4096, because fake_host adds 64B past the pixel bytes).
    const uint64_t image_reqs_size = 1088ull * 2400 * 4 + 4096;
    EXPECT(import_android(535, 1080, 2400, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, image_reqs_size));
    res_types = 0;
    res_size = 0;
    EXPECT(resource_properties_out(535, &res_types, &res_size) == VK_SUCCESS);
    // Image AHBs strip HOST_VISIBLE in vkGetMemoryResourcePropertiesMESA and page-round allocationSize.
    EXPECT(res_types == 0x7 && res_size == image_reqs_size);
    // Explicit-modifier image offers all memory types so UMA GPUs never intersect to zero.
    EXPECT(create_explicit_modifier_image(503, VK_FORMAT_R8G8B8A8_UNORM, 1088 * 4) == VK_SUCCESS);
    const VkMemoryRequirements explicit_reqs = image_requirements(503);
    EXPECT(explicit_reqs.memoryTypeBits == ((1u << 10) - 1));
    EXPECT(allocate_dedicated((*id)++, lowest_type(explicit_reqs.memoryTypeBits & res_types), image_reqs_size, 0,
                              535, true, 503));
    // Oversized image import is rejected at vkAllocateMemory against props.allocationSize.
    EXPECT(import_android(537, 1080, 2400, AHARDWAREBUFFER_FORMAT_R8G8B8A8_UNORM, image_reqs_size + 4096));
    EXPECT(!allocate_dedicated((*id)++, lowest_type(res_types), image_reqs_size + 4096, 0, 537, true, 503));

    // vkGetMemoryResourcePropertiesMESA returns early on host error without clobbering outputs.
    fake_host_fail_ahb_properties(1);
    res_types = 0xdeadbeefu;
    res_size = 0x12345678ull;
    EXPECT(resource_properties_out(535, &res_types, &res_size) == VK_ERROR_INVALID_EXTERNAL_HANDLE);
    EXPECT(res_types == 0xdeadbeefu && res_size == 0x12345678ull);

    // VK_NULL_HANDLE image on vkGetImageDrmFormatModifierPropertiesEXT does not crash.
    VkImageDrmFormatModifierPropertiesEXT null_mod = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_PROPERTIES_EXT};
    DISPATCH(vkGetImageDrmFormatModifierPropertiesEXT, .device = device, .image = VK_NULL_HANDLE,
             .pProperties = &null_mod);
    EXPECT(last_ret == VK_ERROR_UNKNOWN);
}

// Non-modifier DMA_BUF image creation and device image queries are rejected before host.
static void dmabuf_non_modifier_scenarios(void) {
    fake_host_reset_image_calls();
    VkExternalMemoryImageCreateInfo dmabuf_ext = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .handleTypes = DMA_BUF};
    VkImageCreateInfo opt_info = {.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                                  .pNext = &dmabuf_ext,
                                  .imageType = VK_IMAGE_TYPE_2D,
                                  .format = VK_FORMAT_R8G8B8A8_UNORM,
                                  .extent = {64, 64, 1},
                                  .mipLevels = 1,
                                  .arrayLayers = 1,
                                  .samples = VK_SAMPLE_COUNT_1_BIT,
                                  .tiling = VK_IMAGE_TILING_OPTIMAL,
                                  .usage = VK_IMAGE_USAGE_SAMPLED_BIT};
    VkImage opt_img = (VkImage)(uintptr_t)504;
    DISPATCH(vkCreateImage, .device = device, .pCreateInfo = &opt_info, .pImage = &opt_img);
    EXPECT(last_ret == VK_ERROR_FORMAT_NOT_SUPPORTED);

    VkDeviceImageMemoryRequirements dev_req_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_IMAGE_MEMORY_REQUIREMENTS, .pCreateInfo = &opt_info};
    VkMemoryRequirements2 dev_reqs = {.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2,
                                      .memoryRequirements = {.size = 1234, .memoryTypeBits = 0xf}};
    DISPATCH_VOID(vkGetDeviceImageMemoryRequirements, .device = device, .pInfo = &dev_req_info,
                  .pMemoryRequirements = &dev_reqs);
    EXPECT(dev_reqs.memoryRequirements.size == 0 && dev_reqs.memoryRequirements.memoryTypeBits == 0);

    VkImageSubresource2 sub2 = {.sType = VK_STRUCTURE_TYPE_IMAGE_SUBRESOURCE_2,
                                .imageSubresource = {.aspectMask = VK_IMAGE_ASPECT_COLOR_BIT}};
    VkDeviceImageSubresourceInfo dev_sub_info = {
        .sType = VK_STRUCTURE_TYPE_DEVICE_IMAGE_SUBRESOURCE_INFO,
        .pCreateInfo = &opt_info,
        .pSubresource = &sub2};
    VkSubresourceLayout2 dev_layout = {.sType = VK_STRUCTURE_TYPE_SUBRESOURCE_LAYOUT_2,
                                       .subresourceLayout = {.rowPitch = 9999}};
    DISPATCH_VOID(vkGetDeviceImageSubresourceLayout, .device = device, .pInfo = &dev_sub_info,
                  .pLayout = &dev_layout);
    EXPECT(dev_layout.subresourceLayout.rowPitch == 0);
    EXPECT(fake_host_image_calls() == 0);

    // Failed modifier vkGetDeviceImageSubresourceLayout zeroes output instead of returning stale plane.
    VkSubresourceLayout plane = {.offset = 0, .rowPitch = 4352};
    VkExternalMemoryImageCreateInfo bad_ext = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .handleTypes = OPAQUE_FD};
    VkImageDrmFormatModifierExplicitCreateInfoEXT exp_mod = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT,
        .pNext = &bad_ext,
        .drmFormatModifier = 0,
        .drmFormatModifierPlaneCount = 1,
        .pPlaneLayouts = &plane};
    VkImageCreateInfo mod_info = opt_info;
    mod_info.extent = (VkExtent3D){1080, 2400, 1};
    mod_info.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
    mod_info.pNext = &exp_mod;
    dev_sub_info.pCreateInfo = &mod_info;
    dev_layout.subresourceLayout.rowPitch = 9999;
    DISPATCH_VOID(vkGetDeviceImageSubresourceLayout, .device = device, .pInfo = &dev_sub_info,
                  .pLayout = &dev_layout);
    EXPECT(dev_layout.subresourceLayout.rowPitch == 0 && dev_layout.subresourceLayout.size == 0);
}

// Failed exports (zombie memory guards, zero-handleTypes non-export, failed BLOB/import)
// and BLOB memory-type remapping (as on Adreno 829).
static void dmabuf_failed_export_and_remap_scenarios(vkr_object_id *id) {
    // Failed exports, sent as Mesa's Venus sends them (vn_device_memory_alloc_export):
    // without asking for a reply, then the blob, whose failure the guest's
    // vkAllocateMemory returns, then vkFreeMemory through the decoder. A phone
    // (Adreno 829) lost its context to that vkFreeMemory ("failed to look up
    // object 43 of type 8") when the memory had no object.
    EXPECT(create_modifier_image(502, VK_FORMAT_B8G8R8A8_UNORM) == VK_SUCCESS);
    const VkMemoryRequirements wsi = image_requirements(502);
    const vkr_object_id refused = (*id)++;
    fake_host_fail_imports(1);
    EXPECT(!allocate_dedicated(refused, lowest_type(wsi.memoryTypeBits), wsi.size, DMA_BUF, 0, false, 502));
    // Zombie failed-export memory must never reach host bind or query functions.
    {
        fake_host_reset_memory_calls();
        VkDeviceMemory zombie = memory_handle(refused);
        DISPATCH(vkBindImageMemory, .device = device, .image = (VkImage)object(502), .memory = zombie);
        EXPECT(last_ret == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        VkBindImageMemoryInfo bi = {
            .sType = VK_STRUCTURE_TYPE_BIND_IMAGE_MEMORY_INFO, .image = (VkImage)object(502), .memory = zombie};
        DISPATCH(vkBindImageMemory2, .device = device, .bindInfoCount = 1, .pBindInfos = &bi);
        EXPECT(last_ret == VK_ERROR_INVALID_EXTERNAL_HANDLE);

        VkBufferCreateInfo bci = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
                                  .size = 4096,
                                  .usage = VK_BUFFER_USAGE_TRANSFER_SRC_BIT};
        VkBuffer buf_temp = (VkBuffer)(uintptr_t)505;
        DISPATCH(vkCreateBuffer, .device = device, .pCreateInfo = &bci, .pBuffer = &buf_temp);
        EXPECT(last_ret == VK_SUCCESS);
        DISPATCH(vkBindBufferMemory, .device = device, .buffer = (VkBuffer)object(505), .memory = zombie);
        EXPECT(last_ret == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        VkBindBufferMemoryInfo bb = {
            .sType = VK_STRUCTURE_TYPE_BIND_BUFFER_MEMORY_INFO, .buffer = (VkBuffer)object(505), .memory = zombie};
        DISPATCH(vkBindBufferMemory2, .device = device, .bindInfoCount = 1, .pBindInfos = &bb);
        EXPECT(last_ret == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        VkDeviceSize committed = 999;
        DISPATCH_VOID(vkGetDeviceMemoryCommitment, .device = device, .memory = zombie,
                      .pCommittedMemoryInBytes = &committed);
        EXPECT(committed == 0);
        VkDeviceMemoryOpaqueCaptureAddressInfo addr_info = {
            .sType = VK_STRUCTURE_TYPE_DEVICE_MEMORY_OPAQUE_CAPTURE_ADDRESS_INFO, .memory = zombie};
        struct vn_command_vkGetDeviceMemoryOpaqueCaptureAddress addr_args = {
            .device = device, .pInfo = &addr_info, .ret = 999};
        ctx->dispatch.dispatch_vkGetDeviceMemoryOpaqueCaptureAddress(&ctx->dispatch, &addr_args);
        EXPECT(addr_args.ret == 0);
        EXPECT(fake_host_memory_calls() == 0);
        DISPATCH_VOID(vkDestroyBuffer, .device = device, .buffer = (VkBuffer)object(505));
    }
    EXPECT(!export_blob(540, refused, wsi.size, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
    EXPECT(decode_free_memory(refused));
    EXPECT(!vkr_context_get_object(ctx, refused));

    // Export struct with handleTypes == 0 is not an export: failure creates no zombie object.
    {
        const vkr_object_id zero_export = (*id)++;
        VkMemoryDedicatedAllocateInfo dedicated = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO,
                                                   .image = (VkImage)object(502)};
        VkExportMemoryAllocateInfo export_zero = {
            .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, .pNext = &dedicated, .handleTypes = 0};
        VkMemoryAllocateInfo info = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                                     .pNext = &export_zero,
                                     .allocationSize = wsi.size,
                                     .memoryTypeIndex = lowest_type(wsi.memoryTypeBits)};
        VkDeviceMemory temp = (VkDeviceMemory)(uintptr_t)zero_export;
        fake_host_fail_imports(1);
        DISPATCH(vkAllocateMemory, .device = device, .pAllocateInfo = &info, .pMemory = &temp);
        EXPECT(last_ret == VK_ERROR_INVALID_EXTERNAL_HANDLE);
        EXPECT(!vkr_context_get_object(ctx, zero_export));
    }
    // A buffer export whose BLOB AHB cannot be allocated:
    const vkr_object_id no_blob = (*id)++;
    fake_host_fail_allocations(1);
    EXPECT(!allocate(no_blob, 4, 65536, DMA_BUF, 0, false));
    EXPECT(!export_blob(541, no_blob, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
    EXPECT(decode_free_memory(no_blob));
    // A failed import has no export step to report it, and no object, as upstream.
    const vkr_object_id no_import = (*id)++;
    fake_host_fail_imports(1);
    EXPECT(!allocate(no_import, 4, 65536, 0, 530, true));
    EXPECT(!vkr_context_get_object(ctx, no_import));

    // A BLOB AHB that does not allow the guest's memory type, as on Adreno 829
    // (guest type 0, AHB types 0x12): the host imports it with
    // type 1, which has the same flags and heap, and the blob works.
    fake_host_blob_memory_types(0x12);
    const vkr_object_id remapped = (*id)++;
    EXPECT(allocate(remapped, 0, 4096, DMA_BUF, 0, false));
    EXPECT(fake_host_last_memory_type() == 1);
    EXPECT(vkr_context_get_object(ctx, remapped) &&
           ((struct vkr_device_memory *)object(remapped))->memory_type_index == 1);
    EXPECT(export_blob(542, remapped, 4096, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
    // No allowed type has the guest type's flags (type 4 is host-visible), or
    // only as the guest sees them (type 3 is visible and cached on the host):
    // the export fails as before and the context survives.
    const uint32_t incompatible[] = {0x10, 0x08};
    for (size_t i = 0; i < 2; i++) {
        fake_host_blob_memory_types(incompatible[i]);
        const vkr_object_id refused_type = (*id)++;
        EXPECT(!allocate(refused_type, 0, 4096, DMA_BUF, 0, false));
        EXPECT(!export_blob((uint32_t)(543 + i), refused_type, 4096, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE));
        EXPECT(decode_free_memory(refused_type));
    }
    fake_host_blob_memory_types(0);
}

// The emulation's own scenarios, which the switch-off and base builds have
// nothing to compare with. *id is the next free memory id.
static void dmabuf_scenarios(vkr_object_id *id) {
    EXPECT(has_extension("VK_EXT_external_memory_dma_buf"));
    EXPECT(has_extension("VK_EXT_image_drm_format_modifier"));

    dmabuf_srgb_scenarios(id);
    dmabuf_blob_flag_scenarios(id);
    dmabuf_android_import_scenarios(id);
    dmabuf_non_modifier_scenarios();
    dmabuf_failed_export_and_remap_scenarios(id);

    destroy_image(503);
    destroy_image(502);
    for (size_t i = 0; i < 2; i++)
        destroy_image(500 + i);

    dmabuf_qualification_scenarios();
}
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    // The GPU_OPEN request as client.c sends it; worker.c copies the field.
    struct gpu_request open_request = {.op = GPU_OPEN};
    if (argc > 1 && strcmp(argv[1], "absent"))
        open_request.dmabuf = (uint32_t)strtoul(argv[1], NULL, 0);
    const bool on = open_request.dmabuf == 1;
    static const struct vkr_renderer_callbacks callbacks = {.debug_logger = logger, .retire_fence = retire};
    if (!vkr_renderer_init(VKR_RENDERER_THREAD_SYNC | VKR_RENDERER_ASYNC_FENCE_CB, &callbacks))
        return 1;
    ctx = vkr_context_create(1, retire, 4, "test");
    if (!ctx)
        return 1;
#ifdef APPINE_DMABUF_PATCH
    ctx->appine_dmabuf = open_request.dmabuf;
#else
    if (open_request.dmabuf) {
        fprintf(stderr, "this build has no dma-buf switch\n");
        return 1;
    }
#endif

    setup();
    extensions();
    memory_properties();
    const VkExternalMemoryHandleTypeFlagBits handles[] = {0, OPAQUE_FD, DMA_BUF, AHB_HANDLE};
    for (size_t i = 0; i < sizeof(handles) / sizeof(handles[0]); i++)
        image_format(VK_IMAGE_TILING_OPTIMAL, handles[i], false);
    format_properties(false);
    format_properties(true);
    image_format(VK_IMAGE_TILING_LINEAR, DMA_BUF, false);
    image_format(VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT, DMA_BUF, true);
    image_format(VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT, 0, true);
    for (size_t i = 1; i < sizeof(handles) / sizeof(handles[0]); i++)
        external_buffer(handles[i]);
    create_device(on);

    // VK_NULL_HANDLE image on memory-requirement queries must not crash (switch off or on).
    {
        VkMemoryRequirements reqs1 = {0};
        DISPATCH_VOID(vkGetImageMemoryRequirements, .device = device, .image = VK_NULL_HANDLE,
                      .pMemoryRequirements = &reqs1);
        VkImageMemoryRequirementsInfo2 info2 = {.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_REQUIREMENTS_INFO_2,
                                                .image = VK_NULL_HANDLE};
        VkMemoryRequirements2 reqs2 = {.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2};
        DISPATCH_VOID(vkGetImageMemoryRequirements2, .device = device, .pInfo = &info2,
                      .pMemoryRequirements = &reqs2);
    }

    // Ordinary host-visible memory: the forward route's BLOB.
    if (allocate(10, 4, 65536, 0, 0, false) &&
        export_blob(100, 10, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE))
        resource_properties(100);
    // Exportable memory, host-visible and device-local, for each handle type.
    vkr_object_id id = 11;
    for (size_t i = 1; i < sizeof(handles) / sizeof(handles[0]); i++) {
        const uint32_t types[] = {4, 0};
        for (size_t t = 0; t < 2; t++, id++) {
            if (!allocate(id, types[t], 65536, handles[i], 0, false))
                continue;
            // A memory exports once: the second only runs if the first failed.
            if (export_blob((uint32_t)(100 + id), id, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_MAPPABLE))
                resource_properties((uint32_t)(100 + id));
            else if (export_blob((uint32_t)(200 + id), id, 65536, VIRGL_RENDERER_BLOB_FLAG_USE_SHAREABLE))
                resource_properties((uint32_t)(200 + id));
        }
    }
    // Resources from other contexts or the kernel, and imports of them.
    import_resource(300, VIRGL_RESOURCE_FD_DMABUF, 65536);
    import_resource(301, VIRGL_RESOURCE_FD_OPAQUE, 65536);
    resource_properties(300);
    resource_properties(301);
    // Import every resource there is (an unknown one is fatal to the context).
    for (uint32_t r = 100; r < 400; r++)
        if (vkr_context_get_resource(ctx, r))
            allocate(id++, 4, 65536, 0, r, true);
    allocate(id++, 4, 65536, DMA_BUF, 300, true);
    ahb_blob_memory_type_scenarios();
#ifdef APPINE_DMABUF_PATCH
    if (on)
        dmabuf_scenarios(&id);
#else
    (void)on;
#endif

    for (vkr_object_id m = 10; m < id; m++)
        if (vkr_context_get_object(ctx, m))
            free_memory(m);
    for (uint32_t r = 100; r < 600; r++)
        if (vkr_context_get_resource(ctx, r))
            vkr_context_destroy_resource(ctx, r);
    printf("== context fatal: %d\n", ctx->cs_fatal_error);
    printf("== vkDestroyDevice\n");
    DISPATCH_VOID(vkDestroyDevice, .device = device);
    printf("== vkDestroyInstance\n");
    DISPATCH_VOID(vkDestroyInstance, .instance = (VkInstance)ctx->instance);
    vkr_context_destroy(ctx);
    vkr_renderer_fini();
    printf("== live AHBs at exit: %d\n", fake_host_live_ahbs());
    if (failures)
        printf("== %d checks failed\n", failures);
    return failures ? 1 : 0;
}
