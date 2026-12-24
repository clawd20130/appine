// Offline checks of the dma-buf translation in ../dmabuf.c against fake host
// drivers. Build and run with tests/run.
#include "dmabuf.h"
#include <stdio.h>
#include <string.h>

static int checks, failures;
#define CHECK(cond)                                                       \
    do {                                                                  \
        checks++;                                                         \
        if (!(cond)) {                                                    \
            failures++;                                                   \
            fprintf(stderr, "%s:%d: CHECK(%s) failed\n", __FILE__, __LINE__, #cond); \
        }                                                                 \
    } while (0)

#define AHB VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID
#define DMA_BUF VK_EXTERNAL_MEMORY_HANDLE_TYPE_DMA_BUF_BIT_EXT
#define IMPORT_MEMORY_RESOURCE_INFO_MESA ((VkStructureType)1000384002)
/* vulkan_android.h needs <android/hardware_buffer.h>, which hosts lack. */
#define AHB_EXT "VK_ANDROID_external_memory_android_hardware_buffer"

static const void *find(const void *chain, VkStructureType type) {
    for (const VkBaseInStructure *s = ((const VkBaseInStructure *)chain)->pNext; s; s = s->pNext)
        if (s->sType == type)
            return s;
    return NULL;
}

static int host_calls;
static VkFormat seen_format;
static VkImageCreateFlags seen_flags;

// The fake host has neither dma-buf extension: it accepts only optimal tiling
// with the AHB handle type and fails on any modifier structure.
static VkResult VKAPI_PTR fake_image_format(VkPhysicalDevice device, const VkPhysicalDeviceImageFormatInfo2 *info,
                                            VkImageFormatProperties2 *props) {
    (void)device;
    host_calls++;
    seen_format = info->format;
    seen_flags = info->flags;
    if (find(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT) ||
        info->tiling == VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT)
        return VK_ERROR_UNKNOWN;
    const VkPhysicalDeviceExternalImageFormatInfo *external =
        find(info, VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO);
    if (external && external->handleType != AHB)
        return VK_ERROR_FORMAT_NOT_SUPPORTED;
    props->imageFormatProperties = (VkImageFormatProperties){
        .maxExtent = {16384, 16384, 1},
        .maxMipLevels = 15,
        .maxArrayLayers = 2048,
        .sampleCounts = VK_SAMPLE_COUNT_1_BIT | VK_SAMPLE_COUNT_4_BIT,
        .maxResourceSize = 1u << 31,
    };
    VkExternalImageFormatProperties *ext = (void *)find(props, VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES);
    if (ext && external)
        ext->externalMemoryProperties = (VkExternalMemoryProperties){
            .externalMemoryFeatures = VK_EXTERNAL_MEMORY_FEATURE_DEDICATED_ONLY_BIT |
                                      VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT |
                                      VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT,
            .exportFromImportedHandleTypes = AHB,
            .compatibleHandleTypes = AHB,
        };
    return VK_SUCCESS;
}

static void VKAPI_PTR fake_format(VkPhysicalDevice device, VkFormat format, VkFormatProperties2 *props) {
    (void)device;
    (void)format;
    host_calls++;
    // Any modifier list reaching the host would be overwritten with garbage.
    VkDrmFormatModifierPropertiesListEXT *list =
        (void *)find(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT);
    if (list)
        list->drmFormatModifierCount = 99;
    VkDrmFormatModifierPropertiesList2EXT *list2 =
        (void *)find(props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_2_EXT);
    if (list2)
        list2->drmFormatModifierCount = 99;
    props->formatProperties.optimalTilingFeatures =
        VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT | VK_FORMAT_FEATURE_DISJOINT_BIT;
    props->formatProperties.linearTilingFeatures = VK_FORMAT_FEATURE_TRANSFER_SRC_BIT;
    VkFormatProperties3 *props3 = (void *)find(props, VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_3);
    if (props3)
        props3->optimalTilingFeatures = VK_FORMAT_FEATURE_2_SAMPLED_IMAGE_BIT |
                                        VK_FORMAT_FEATURE_2_STORAGE_READ_WITHOUT_FORMAT_BIT |
                                        VK_FORMAT_FEATURE_2_DISJOINT_BIT;
}

static VkExternalMemoryHandleTypeFlagBits seen_buffer_handle;
static void VKAPI_PTR fake_buffer(VkPhysicalDevice device, const VkPhysicalDeviceExternalBufferInfo *info,
                                  VkExternalBufferProperties *props) {
    (void)device;
    host_calls++;
    seen_buffer_handle = info->handleType;
    props->externalMemoryProperties = (VkExternalMemoryProperties){
        .externalMemoryFeatures = VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT,
        .exportFromImportedHandleTypes = info->handleType == AHB ? AHB : 0,
        .compatibleHandleTypes = info->handleType == AHB ? AHB : 0,
    };
}

static uint32_t spec_version(const char *name) {
    return !strcmp(name, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) ? 2 : 1;
}
static uint32_t no_version(const char *name) {
    return strcmp(name, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) ? 1 : 0;
}

static void test_formats_and_usage(void) {
    uint32_t ahb = 0, bpp = 0;
    CHECK(appine_dmabuf_format(VK_FORMAT_R8G8B8A8_UNORM, &ahb, &bpp) && ahb == APPINE_AHB_R8G8B8A8_UNORM && bpp == 4);
    CHECK(appine_dmabuf_format(VK_FORMAT_B8G8R8A8_UNORM, &ahb, &bpp) && ahb == APPINE_AHB_B8G8R8A8_UNORM && bpp == 4);
    CHECK(appine_dmabuf_format(VK_FORMAT_R8G8B8_UNORM, &ahb, &bpp) && ahb == APPINE_AHB_R8G8B8_UNORM && bpp == 3);
    CHECK(appine_dmabuf_format(VK_FORMAT_R5G6B5_UNORM_PACK16, &ahb, &bpp) && bpp == 2);
    CHECK(appine_dmabuf_format(VK_FORMAT_R16G16B16A16_SFLOAT, &ahb, &bpp) && bpp == 8);
    CHECK(appine_dmabuf_format(VK_FORMAT_A2B10G10R10_UNORM_PACK32, &ahb, &bpp) && ahb == APPINE_AHB_R10G10B10A2_UNORM);
    // SRGB on the UNORM AHB formats.
    CHECK(appine_dmabuf_format(VK_FORMAT_R8G8B8A8_SRGB, &ahb, &bpp) && ahb == APPINE_AHB_R8G8B8A8_UNORM && bpp == 4);
    CHECK(appine_dmabuf_format(VK_FORMAT_B8G8R8A8_SRGB, &ahb, &bpp) && ahb == APPINE_AHB_B8G8R8A8_UNORM && bpp == 4);
    CHECK(appine_dmabuf_host_format(VK_FORMAT_R8G8B8A8_SRGB) == VK_FORMAT_R8G8B8A8_UNORM);
    CHECK(appine_dmabuf_host_format(VK_FORMAT_B8G8R8A8_SRGB) == VK_FORMAT_B8G8R8A8_UNORM);
    CHECK(appine_dmabuf_host_format(VK_FORMAT_B8G8R8A8_UNORM) == VK_FORMAT_B8G8R8A8_UNORM);
    CHECK(!appine_dmabuf_format(VK_FORMAT_R8G8B8_SRGB, NULL, NULL));
    CHECK(!appine_dmabuf_format(VK_FORMAT_D16_UNORM, NULL, NULL));
    CHECK(!appine_dmabuf_format(VK_FORMAT_G8_B8R8_2PLANE_420_UNORM, NULL, NULL));

    const uint64_t base = APPINE_AHB_GPU_SAMPLED_IMAGE | APPINE_AHB_CPU_READ_OFTEN | APPINE_AHB_CPU_WRITE_OFTEN;
    CHECK(appine_dmabuf_image_usage(VK_IMAGE_USAGE_TRANSFER_SRC_BIT, 0) == base);
    CHECK(appine_dmabuf_image_usage(VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT, 0) ==
          (base | APPINE_AHB_GPU_FRAMEBUFFER));
    CHECK(appine_dmabuf_image_usage(VK_IMAGE_USAGE_STORAGE_BIT, VK_IMAGE_CREATE_CUBE_COMPATIBLE_BIT) ==
          (base | APPINE_AHB_GPU_DATA_BUFFER | APPINE_AHB_GPU_CUBE_MAP));
    CHECK(appine_dmabuf_image_usage(0, VK_IMAGE_CREATE_PROTECTED_BIT) == (base | APPINE_AHB_PROTECTED_CONTENT));
    CHECK(appine_dmabuf_buffer_usage() ==
          (APPINE_AHB_GPU_DATA_BUFFER | APPINE_AHB_CPU_READ_OFTEN | APPINE_AHB_CPU_WRITE_OFTEN));
}

static void test_extensions(void) {
    CHECK(appine_dmabuf_wanted(true, false, false, true, true));
    CHECK(!appine_dmabuf_wanted(false, false, false, true, true));
    CHECK(!appine_dmabuf_wanted(true, true, false, true, true));
    CHECK(!appine_dmabuf_wanted(true, false, true, true, true));
    CHECK(!appine_dmabuf_wanted(true, false, false, false, true));
    CHECK(!appine_dmabuf_wanted(true, false, false, true, false));

    VkExtensionProperties exts[4] = {{.extensionName = VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME, .specVersion = 1}};
    uint32_t count = appine_dmabuf_add_extensions(exts, 1, spec_version);
    CHECK(count == 3);
    CHECK(!strcmp(exts[1].extensionName, VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME) && exts[1].specVersion == 1);
    CHECK(!strcmp(exts[2].extensionName, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME) && exts[2].specVersion == 2);
    CHECK(appine_dmabuf_add_extensions(exts, count, spec_version) == 3);
    // An extension the protocol does not know is not advertised.
    CHECK(appine_dmabuf_add_extensions(exts, 1, no_version) == 2);

    const char *names[] = {"VK_KHR_swapchain", VK_EXT_EXTERNAL_MEMORY_DMA_BUF_EXTENSION_NAME,
                           VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME, VK_EXT_IMAGE_DRM_FORMAT_MODIFIER_EXTENSION_NAME,
                           AHB_EXT};
    CHECK(appine_dmabuf_filter_extensions(names, 5) == 3);
    CHECK(!strcmp(names[0], "VK_KHR_swapchain") && !strcmp(names[1], VK_KHR_EXTERNAL_MEMORY_FD_EXTENSION_NAME) &&
          !strcmp(names[2], AHB_EXT));
}

static VkImageCreateInfo image_info(const void *next) {
    return (VkImageCreateInfo){.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO,
                               .pNext = next,
                               .imageType = VK_IMAGE_TYPE_2D,
                               .format = VK_FORMAT_B8G8R8A8_UNORM,
                               .extent = {1080, 2400, 1},
                               .mipLevels = 1,
                               .arrayLayers = 1,
                               .samples = VK_SAMPLE_COUNT_1_BIT,
                               .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
                               .usage = VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT | VK_IMAGE_USAGE_SAMPLED_BIT};
}

static void test_rewrite_image(void) {
    // Zink's allocation: a modifier list, external DMA_BUF, a view format list.
    const uint64_t mods[] = {0x0100000000000001ull, APPINE_DRM_FORMAT_MOD_LINEAR};
    VkFormat views[] = {VK_FORMAT_B8G8R8A8_UNORM, VK_FORMAT_B8G8R8A8_SRGB};
    VkImageFormatListCreateInfo list_formats = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO, .viewFormatCount = 2, .pViewFormats = views};
    VkExternalMemoryImageCreateInfo external = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .pNext = &list_formats, .handleTypes = DMA_BUF};
    VkImageDrmFormatModifierListCreateInfoEXT list = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT,
        .pNext = &external,
        .drmFormatModifierCount = 2,
        .pDrmFormatModifiers = mods};
    VkImageCreateInfo info = image_info(&list);
    struct appine_dmabuf_chain local;
    struct appine_dmabuf_image img;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    CHECK(info.tiling == VK_IMAGE_TILING_OPTIMAL);
    CHECK(info.pNext == &external && external.pNext == &list_formats && external.handleTypes == AHB);
    CHECK(!find(&info, VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT));
    CHECK(!img.explicit_layout && img.width == 1080 && img.height == 2400 && img.bpp == 4 &&
          img.ahb_format == APPINE_AHB_B8G8R8A8_UNORM && !img.ahb);
    // A UNORM image keeps its format, flags and view list.
    CHECK(info.format == VK_FORMAT_B8G8R8A8_UNORM && img.host_format == VK_FORMAT_B8G8R8A8_UNORM && !info.flags &&
          !list_formats.pNext);
    CHECK(img.ahb_usage & APPINE_AHB_GPU_FRAMEBUFFER);

    // No LINEAR in the list.
    VkImageDrmFormatModifierListCreateInfoEXT tiled = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT,
        .drmFormatModifierCount = 1,
        .pDrmFormatModifiers = mods};
    info = image_info(&tiled);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);

    // An import: explicit LINEAR, no external struct (local supplies AHB).
    VkSubresourceLayout plane = {.offset = 0, .rowPitch = 4352};
    VkImageDrmFormatModifierExplicitCreateInfoEXT explicit_info = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_EXPLICIT_CREATE_INFO_EXT,
        .drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR,
        .drmFormatModifierPlaneCount = 1,
        .pPlaneLayouts = &plane};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    CHECK(info.pNext == &local.external && !local.external.pNext && local.external.handleTypes == AHB &&
          local.external.sType == VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO);
    CHECK(img.explicit_layout && img.plane.rowPitch == 4352);

    explicit_info.drmFormatModifierPlaneCount = 2;
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    explicit_info.drmFormatModifierPlaneCount = 1;
    explicit_info.drmFormatModifier = 1;
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    explicit_info.drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR;

    // Explicit plane layout validation (NULL, non-zero offset, narrow/unaligned/overflow pitch, short size).
    explicit_info.pPlaneLayouts = NULL;
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    explicit_info.pPlaneLayouts = &plane;
    plane = (VkSubresourceLayout){.offset = 64, .rowPitch = 4352};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4316};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4322};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = ((uint64_t)UINT32_MAX + 1) * 4};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = (UINT64_MAX / 2400) + 4};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4352, .size = 100};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_INVALID_DRM_FORMAT_MODIFIER_PLANE_LAYOUT_EXT);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4352, .size = 4352ull * 2400};
    info = image_info(&explicit_info);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4352};

    // Both modifier structs (VUID-VkImageCreateInfo-tiling-02261) and duplicates.
    tiled.pNext = &explicit_info;
    explicit_info.pNext = NULL;
    info = image_info(&tiled);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    tiled.pNext = NULL;
    VkImageDrmFormatModifierListCreateInfoEXT dup_list = list;
    dup_list.pNext = NULL;
    list.pNext = &dup_list;
    info = image_info(&list);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    list.pNext = NULL;
    VkExternalMemoryImageCreateInfo dup_ext1 = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .handleTypes = DMA_BUF};
    VkExternalMemoryImageCreateInfo dup_ext0 = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .pNext = &dup_ext1, .handleTypes = DMA_BUF};
    list.pNext = &dup_ext0;
    info = image_info(&list);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    list.pNext = NULL;

    // Zero extent rejected.
    info = image_info(&list);
    info.extent.width = 0;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    info = image_info(&list);
    info.extent.height = 0;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);

    // Non-modifier DMA_BUF detection (including duplicate external structs).
    VkExternalMemoryImageCreateInfo opaque_ext = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
        .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT};
    VkExternalMemoryImageCreateInfo dmabuf_ext = {
        .sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO, .handleTypes = DMA_BUF};
    info = image_info(NULL);
    info.tiling = VK_IMAGE_TILING_OPTIMAL;
    CHECK(!appine_dmabuf_image_has_dmabuf(&info));
    info.pNext = &opaque_ext;
    CHECK(!appine_dmabuf_image_has_dmabuf(&info));
    opaque_ext.pNext = &dmabuf_ext;
    CHECK(appine_dmabuf_image_has_dmabuf(&info));
    opaque_ext.pNext = NULL;

    // Another handle type, mipmaps, layers, an unsupported format.
    VkExternalMemoryImageCreateInfo opaque = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO,
                                              .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT};
    list.pNext = &opaque;
    info = image_info(&list);
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    list.pNext = NULL;
    info = image_info(&list);
    info.mipLevels = 2;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    info = image_info(&list);
    info.arrayLayers = 2;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    info = image_info(&list);
    info.format = VK_FORMAT_D32_SFLOAT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    info = image_info(&list);
    info.flags = VK_IMAGE_CREATE_DISJOINT_BIT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
}

// SRGB images: the host image is UNORM (the AHB's format), mutable, and lists
// UNORM, SRGB and the guest's view formats.
static void test_rewrite_srgb(void) {
    const uint64_t linear = APPINE_DRM_FORMAT_MOD_LINEAR;
    VkImageDrmFormatModifierListCreateInfoEXT list = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_DRM_FORMAT_MODIFIER_LIST_CREATE_INFO_EXT,
        .drmFormatModifierCount = 1,
        .pDrmFormatModifiers = &linear};
    struct appine_dmabuf_chain local;
    struct appine_dmabuf_image img;

    // The Wayland WSI's first choice: no view list, not mutable.
    VkImageCreateInfo info = image_info(&list);
    info.format = VK_FORMAT_B8G8R8A8_SRGB;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    CHECK(info.format == VK_FORMAT_B8G8R8A8_UNORM && info.flags == VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT);
    CHECK(img.format == VK_FORMAT_B8G8R8A8_SRGB && img.host_format == VK_FORMAT_B8G8R8A8_UNORM &&
          img.ahb_format == APPINE_AHB_B8G8R8A8_UNORM && img.bpp == 4);
    const VkImageFormatListCreateInfo *views = find(&info, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO);
    CHECK(views == &local.list && views->viewFormatCount == 2 && views->pViewFormats[0] == VK_FORMAT_B8G8R8A8_UNORM &&
          views->pViewFormats[1] == VK_FORMAT_B8G8R8A8_SRGB);
    CHECK(find(&info, VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO) == &local.external &&
          local.external.handleTypes == AHB && info.tiling == VK_IMAGE_TILING_OPTIMAL);

    // A guest list is merged, without duplicates, and leaves the chain.
    VkFormat guest_formats[] = {VK_FORMAT_R8G8B8A8_SRGB, VK_FORMAT_R8G8B8A8_UINT};
    VkImageFormatListCreateInfo guest = {
        .sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO, .viewFormatCount = 2, .pViewFormats = guest_formats};
    list.pNext = &guest;
    info = image_info(&list);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    info.flags = VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    CHECK(info.format == VK_FORMAT_R8G8B8A8_UNORM && img.ahb_format == APPINE_AHB_R8G8B8A8_UNORM);
    views = find(&info, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO);
    CHECK(views == &local.list && views->viewFormatCount == 3 && views->pViewFormats[0] == VK_FORMAT_R8G8B8A8_UNORM &&
          views->pViewFormats[1] == VK_FORMAT_R8G8B8A8_SRGB && views->pViewFormats[2] == VK_FORMAT_R8G8B8A8_UINT);
    CHECK(views->pNext == &local.external || find(views, VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_IMAGE_CREATE_INFO));
    int lists = 0;
    for (const VkBaseInStructure *s = info.pNext; s; s = s->pNext)
        lists += s->sType == VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO;
    CHECK(lists == 1);

    // Mutable without a list: every compatible view stays allowed.
    list.pNext = NULL;
    info = image_info(&list);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    info.flags = VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS);
    CHECK(info.format == VK_FORMAT_R8G8B8A8_UNORM && info.flags == VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT &&
          !find(&info, VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO));

    // More view formats than the decoder has room for.
    VkFormat many[APPINE_DMABUF_VIEW_FORMATS];
    for (uint32_t i = 0; i < APPINE_DMABUF_VIEW_FORMATS; i++)
        many[i] = (VkFormat)(1000 + i);
    guest = (VkImageFormatListCreateInfo){.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_LIST_CREATE_INFO,
                                          .viewFormatCount = APPINE_DMABUF_VIEW_FORMATS - 2,
                                          .pViewFormats = many};
    list.pNext = &guest;
    info = image_info(&list);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    info.flags = VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_SUCCESS &&
          local.list.viewFormatCount == APPINE_DMABUF_VIEW_FORMATS);
    guest.viewFormatCount = APPINE_DMABUF_VIEW_FORMATS - 1;
    info = image_info(&list);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    info.flags = VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);

    // Duplicate VkImageFormatListCreateInfo rejected.
    VkImageFormatListCreateInfo dup_guest = guest;
    dup_guest.viewFormatCount = 1;
    dup_guest.pNext = NULL;
    guest.viewFormatCount = 1;
    guest.pNext = &dup_guest;
    list.pNext = &guest;
    info = image_info(&list);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    CHECK(appine_dmabuf_rewrite_image(&info, &local, &img) == VK_ERROR_FORMAT_NOT_SUPPORTED);
    guest.pNext = NULL;

    // An SRGB image takes its UNORM AHB (VUID-VkMemoryAllocateInfo-pNext-02387
    // compares formats in the driver; this compares AHB formats).
    const struct appine_ahb_desc desc = {
        .width = 1080, .height = 2400, .layers = 1, .format = APPINE_AHB_R8G8B8A8_UNORM, .stride = 1088};
    CHECK(appine_dmabuf_matches(&img, &desc));
    struct appine_ahb_desc bgra = desc;
    bgra.format = APPINE_AHB_B8G8R8A8_UNORM;
    CHECK(!appine_dmabuf_matches(&img, &bgra));
}

static void test_ahb_size(void) {
    uint64_t size = 0;
    struct appine_ahb_desc desc = {.width = 65536, .height = 1, .layers = 1, .format = APPINE_AHB_BLOB};
    CHECK(appine_dmabuf_ahb_size(&desc, &size) && size == 65536);
    desc.height = 2;
    CHECK(!appine_dmabuf_ahb_size(&desc, &size));
    desc = (struct appine_ahb_desc){
        .width = 1080, .height = 2400, .layers = 1, .format = APPINE_AHB_B8G8R8A8_UNORM, .stride = 1088};
    CHECK(appine_dmabuf_ahb_size(&desc, &size) && size == 1088ull * 2400 * 4);
    desc.format = APPINE_AHB_R5G6B5_UNORM;
    CHECK(appine_dmabuf_ahb_size(&desc, &size) && size == 1088ull * 2400 * 2);
    desc.layers = 2;
    CHECK(!appine_dmabuf_ahb_size(&desc, &size));
    desc.layers = 1;
    desc.stride = 1000;
    CHECK(!appine_dmabuf_ahb_size(&desc, &size));
    desc.stride = 1088;
    desc.format = 0x23; // AHARDWAREBUFFER_FORMAT_Y8Cb8Cr8_420
    CHECK(!appine_dmabuf_ahb_size(&desc, &size));
}

static void test_image_format_properties(void) {
    VkPhysicalDeviceExternalImageFormatInfo external = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO, .handleType = DMA_BUF};
    VkPhysicalDeviceImageDrmFormatModifierInfoEXT modifier = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_DRM_FORMAT_MODIFIER_INFO_EXT,
        .pNext = &external,
        .drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR};
    VkPhysicalDeviceImageFormatInfo2 info = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_IMAGE_FORMAT_INFO_2,
                                             .pNext = &modifier,
                                             .format = VK_FORMAT_R8G8B8A8_UNORM,
                                             .type = VK_IMAGE_TYPE_2D,
                                             .tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT,
                                             .usage = VK_IMAGE_USAGE_SAMPLED_BIT};
    VkExternalImageFormatProperties ext = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_IMAGE_FORMAT_PROPERTIES};
    VkImageFormatProperties2 props = {.sType = VK_STRUCTURE_TYPE_IMAGE_FORMAT_PROPERTIES_2, .pNext = &ext};

    host_calls = 0;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) == VK_SUCCESS);
    CHECK(host_calls == 1);
    const VkImageFormatProperties *p = &props.imageFormatProperties;
    CHECK(p->maxMipLevels == 1 && p->maxArrayLayers == 1 && p->sampleCounts == VK_SAMPLE_COUNT_1_BIT &&
          p->maxExtent.width == 16384 && p->maxExtent.depth == 1);
    const VkExternalMemoryProperties *m = &ext.externalMemoryProperties;
    CHECK(m->compatibleHandleTypes == DMA_BUF && m->exportFromImportedHandleTypes == DMA_BUF &&
          (m->externalMemoryFeatures & VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT) &&
          (m->externalMemoryFeatures & VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT));
    // The guest's chain is restored for the reply encoder.
    CHECK(info.tiling == VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT && info.pNext == &modifier &&
          modifier.pNext == &external && external.handleType == DMA_BUF);

    // A non-linear modifier never reaches the host.
    host_calls = 0;
    modifier.drmFormatModifier = 0x0100000000000001ull;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    CHECK(host_calls == 0 && info.pNext == &modifier && modifier.pNext == &external);
    modifier.drmFormatModifier = APPINE_DRM_FORMAT_MOD_LINEAR;

    // Unsupported format and 3D type.
    info.format = VK_FORMAT_D24_UNORM_S8_UINT;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    info.format = VK_FORMAT_R8G8B8A8_UNORM;
    info.type = VK_IMAGE_TYPE_3D;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    info.type = VK_IMAGE_TYPE_2D;
    CHECK(host_calls == 0);

    // DMA_BUF needs modifier tiling; other queries pass through untouched.
    info.tiling = VK_IMAGE_TILING_OPTIMAL;
    info.pNext = &external;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    CHECK(host_calls == 0);
    info.pNext = NULL;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) == VK_SUCCESS);
    CHECK(host_calls == 1 && props.imageFormatProperties.maxMipLevels == 15);

    // A modifier query without external memory: the host sees an AHB image,
    // the guest no external properties, and its chain comes back unchanged.
    modifier.pNext = NULL;
    info.pNext = &modifier;
    info.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
    ext.externalMemoryProperties = (VkExternalMemoryProperties){0};
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) == VK_SUCCESS);
    CHECK(host_calls == 2 && props.imageFormatProperties.maxMipLevels == 1);
    CHECK(ext.externalMemoryProperties.compatibleHandleTypes == 0);
    CHECK(info.pNext == &modifier && !modifier.pNext);
    CHECK(seen_format == VK_FORMAT_R8G8B8A8_UNORM && !seen_flags);

    // SRGB: the host is asked about the image it would create, the guest's
    // query comes back unchanged.
    info.format = VK_FORMAT_B8G8R8A8_SRGB;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) == VK_SUCCESS);
    CHECK(host_calls == 3 && seen_format == VK_FORMAT_B8G8R8A8_UNORM &&
          seen_flags == VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT);
    CHECK(info.format == VK_FORMAT_B8G8R8A8_SRGB && !info.flags);
    info.format = VK_FORMAT_R8G8B8A8_SRGB;
    modifier.pNext = &external;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) == VK_SUCCESS);
    CHECK(seen_format == VK_FORMAT_R8G8B8A8_UNORM && seen_flags == VK_IMAGE_CREATE_MUTABLE_FORMAT_BIT &&
          ext.externalMemoryProperties.compatibleHandleTypes == DMA_BUF);
    CHECK(info.format == VK_FORMAT_R8G8B8A8_SRGB && !info.flags && external.handleType == DMA_BUF);

    // Duplicate modifier or external structs never reach the host.
    host_calls = 0;
    VkPhysicalDeviceImageDrmFormatModifierInfoEXT dup_mod = modifier;
    dup_mod.pNext = NULL;
    modifier.pNext = &dup_mod;
    info.pNext = &modifier;
    info.tiling = VK_IMAGE_TILING_DRM_FORMAT_MODIFIER_EXT;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    CHECK(host_calls == 0 && info.pNext == &modifier && modifier.pNext == &dup_mod);
    modifier.pNext = NULL;
    info.tiling = VK_IMAGE_TILING_OPTIMAL;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    CHECK(host_calls == 0);
    VkPhysicalDeviceExternalImageFormatInfo opaque_ext = {
        .sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_IMAGE_FORMAT_INFO,
        .pNext = &external,
        .handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT};
    info.pNext = &opaque_ext;
    CHECK(appine_dmabuf_image_format_properties(fake_image_format, NULL, &info, &props) ==
          VK_ERROR_FORMAT_NOT_SUPPORTED);
    CHECK(host_calls == 0);
}

static void test_format_properties(void) {
    VkDrmFormatModifierPropertiesEXT entries[2];
    VkDrmFormatModifierProperties2EXT entries2[2];
    VkDrmFormatModifierPropertiesList2EXT list2 = {.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_2_EXT};
    VkFormatProperties3 props3 = {.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_3, .pNext = &list2};
    VkDrmFormatModifierPropertiesListEXT list = {.sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT,
                                                 .pNext = &props3};
    VkFormatProperties2 props = {.sType = VK_STRUCTURE_TYPE_FORMAT_PROPERTIES_2, .pNext = &list};

    // Count queries.
    host_calls = 0;
    appine_dmabuf_format_properties(fake_format, NULL, VK_FORMAT_R8G8B8A8_UNORM, &props);
    CHECK(host_calls == 1 && list.drmFormatModifierCount == 1 && list2.drmFormatModifierCount == 1);
    CHECK(props.pNext == &list && list.pNext == &props3 && props3.pNext == &list2 && !list2.pNext);

    list.pDrmFormatModifierProperties = entries;
    list2.pDrmFormatModifierProperties = entries2;
    memset(entries, 0xff, sizeof(entries));
    memset(entries2, 0xff, sizeof(entries2));
    list.drmFormatModifierCount = list2.drmFormatModifierCount = 2;
    appine_dmabuf_format_properties(fake_format, NULL, VK_FORMAT_R8G8B8A8_UNORM, &props);
    CHECK(list.drmFormatModifierCount == 1 && entries[0].drmFormatModifier == APPINE_DRM_FORMAT_MOD_LINEAR &&
          entries[0].drmFormatModifierPlaneCount == 1 &&
          entries[0].drmFormatModifierTilingFeatures ==
              (VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT));
    CHECK(list2.drmFormatModifierCount == 1 && entries2[0].drmFormatModifier == APPINE_DRM_FORMAT_MOD_LINEAR &&
          entries2[0].drmFormatModifierTilingFeatures ==
              (VK_FORMAT_FEATURE_2_SAMPLED_IMAGE_BIT | VK_FORMAT_FEATURE_2_STORAGE_READ_WITHOUT_FORMAT_BIT));
    CHECK(entries[1].drmFormatModifierPlaneCount == UINT32_MAX);
    CHECK(props.formatProperties.linearTilingFeatures == VK_FORMAT_FEATURE_TRANSFER_SRC_BIT);

    // A zero-sized array, and a format without AHB equivalent.
    list.drmFormatModifierCount = 0;
    appine_dmabuf_format_properties(fake_format, NULL, VK_FORMAT_R8G8B8A8_UNORM, &props);
    CHECK(list.drmFormatModifierCount == 0 && list2.drmFormatModifierCount == 1);
    list.pDrmFormatModifierProperties = NULL;
    appine_dmabuf_format_properties(fake_format, NULL, VK_FORMAT_R8G8B8_SRGB, &props);
    CHECK(list.drmFormatModifierCount == 0 && list2.drmFormatModifierCount == 0);

    // Both SRGB formats offer LINEAR.
    const VkFormat srgb[] = {VK_FORMAT_B8G8R8A8_SRGB, VK_FORMAT_R8G8B8A8_SRGB};
    for (size_t i = 0; i < 2; i++) {
        list.pDrmFormatModifierProperties = entries;
        list.drmFormatModifierCount = 2;
        list2.pDrmFormatModifierProperties = NULL;
        memset(entries, 0, sizeof(entries));
        appine_dmabuf_format_properties(fake_format, NULL, srgb[i], &props);
        CHECK(list.drmFormatModifierCount == 1 && entries[0].drmFormatModifier == APPINE_DRM_FORMAT_MOD_LINEAR &&
              entries[0].drmFormatModifierPlaneCount == 1 &&
              (entries[0].drmFormatModifierTilingFeatures & VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT));
        CHECK(list2.drmFormatModifierCount == 1);
    }

    // Duplicate modifier list never reaches the host and stays linked.
    VkDrmFormatModifierPropertiesListEXT dup_list = {
        .sType = VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT, .drmFormatModifierCount = 7};
    list.pNext = &dup_list;
    dup_list.pNext = &props3;
    list.pDrmFormatModifierProperties = NULL;
    appine_dmabuf_format_properties(fake_format, NULL, VK_FORMAT_R8G8B8A8_UNORM, &props);
    CHECK(list.drmFormatModifierCount == 1 && dup_list.drmFormatModifierCount == 0);
    CHECK(find(&props, VK_STRUCTURE_TYPE_DRM_FORMAT_MODIFIER_PROPERTIES_LIST_EXT) != NULL);
}

static void test_buffers(void) {
    VkPhysicalDeviceExternalBufferInfo info = {.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_EXTERNAL_BUFFER_INFO,
                                               .usage = VK_BUFFER_USAGE_STORAGE_BUFFER_BIT,
                                               .handleType = DMA_BUF};
    VkExternalBufferProperties props = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_BUFFER_PROPERTIES};
    appine_dmabuf_external_buffer_properties(fake_buffer, NULL, &info, &props);
    CHECK(seen_buffer_handle == AHB && info.handleType == DMA_BUF);
    CHECK(props.externalMemoryProperties.compatibleHandleTypes == DMA_BUF &&
          props.externalMemoryProperties.exportFromImportedHandleTypes == DMA_BUF &&
          props.externalMemoryProperties.externalMemoryFeatures ==
              (VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT | VK_EXTERNAL_MEMORY_FEATURE_IMPORTABLE_BIT));
    info.handleType = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    appine_dmabuf_external_buffer_properties(fake_buffer, NULL, &info, &props);
    CHECK(seen_buffer_handle == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT &&
          props.externalMemoryProperties.compatibleHandleTypes == 0);

    VkExternalMemoryProperties none = {.externalMemoryFeatures = VK_EXTERNAL_MEMORY_FEATURE_EXPORTABLE_BIT};
    appine_dmabuf_fix_external_properties(&none);
    CHECK(none.externalMemoryFeatures == 0 && none.compatibleHandleTypes == 0);

    VkExternalMemoryBufferCreateInfo external2 = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
                                                  .handleTypes = DMA_BUF};
    VkExternalMemoryBufferCreateInfo external = {.sType = VK_STRUCTURE_TYPE_EXTERNAL_MEMORY_BUFFER_CREATE_INFO,
                                                 .pNext = &external2,
                                                 .handleTypes = DMA_BUF};
    VkBufferCreateInfo create = {.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO, .pNext = &external, .size = 4096};
    appine_dmabuf_rewrite_buffer(&create);
    CHECK(external.handleTypes == AHB && external2.handleTypes == AHB);
    external.pNext = NULL;
    external.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    appine_dmabuf_rewrite_buffer(&create);
    CHECK(external.handleTypes == VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT);
}

static void test_requirements_and_layout(void) {
    // Adreno 829's first four types (from its vkjson): three device-local,
    // then device-local + host-visible + cached.
    VkPhysicalDeviceMemoryProperties mem = {.memoryTypeCount = 4};
    mem.memoryTypes[0].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    mem.memoryTypes[1].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    mem.memoryTypes[2].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    mem.memoryTypes[3].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                       VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    CHECK(appine_dmabuf_image_memory_types(0xf, &mem) == 0x7);
    CHECK(appine_dmabuf_image_memory_types(0x8, &mem) == 0x8);

    // UMA GPU: general types are HOST_VISIBLE; only LAZILY_ALLOCATED and PROTECTED omit it.
    // Filtering the AHB's actual types (0x3) preserves them instead of narrowing to 0xc.
    VkPhysicalDeviceMemoryProperties uma = {.memoryTypeCount = 4};
    uma.memoryTypes[0].propertyFlags =
        VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    uma.memoryTypes[1].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT |
                                       VK_MEMORY_PROPERTY_HOST_COHERENT_BIT | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    uma.memoryTypes[2].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_LAZILY_ALLOCATED_BIT;
    uma.memoryTypes[3].propertyFlags = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT | VK_MEMORY_PROPERTY_PROTECTED_BIT;
    CHECK(appine_dmabuf_image_memory_types(0x3, &uma) == 0x3);
    CHECK(appine_dmabuf_image_memory_types(0xf, &uma) == 0xc);

    struct appine_dmabuf_image img = {.format = VK_FORMAT_R8G8B8A8_UNORM,
                                      .width = 1080,
                                      .height = 2400,
                                      .bpp = 4,
                                      .ahb_format = APPINE_AHB_R8G8B8A8_UNORM,
                                      .size = 10522624,
                                      .memory_types = 0x7};
    VkMemoryDedicatedRequirements dedicated = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_REQUIREMENTS};
    VkMemoryRequirements2 reqs = {.sType = VK_STRUCTURE_TYPE_MEMORY_REQUIREMENTS_2, .pNext = &dedicated};
    appine_dmabuf_image_requirements(&img, &reqs);
    CHECK(reqs.memoryRequirements.size == 10522624 && reqs.memoryRequirements.memoryTypeBits == 0x7 &&
          reqs.memoryRequirements.alignment == 4096);
    CHECK(dedicated.requiresDedicatedAllocation && dedicated.prefersDedicatedAllocation);
    // An allocationSize past whole pages: the guest's blob takes the next page.
    img.size = 10522624 + 64;
    appine_dmabuf_image_requirements(&img, &reqs);
    CHECK(reqs.memoryRequirements.size == 10522624 + 4096);
    img.size = 10522624;

    // gralloc padded each row to 1088 pixels.
    const struct appine_ahb_desc desc = {
        .width = 1080, .height = 2400, .layers = 1, .format = APPINE_AHB_R8G8B8A8_UNORM, .stride = 1088};
    VkSubresourceLayout layout;
    CHECK(appine_dmabuf_plane_layout(&img, &desc, VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT, &layout));
    CHECK(layout.offset == 0 && layout.rowPitch == 4352 && layout.size == 4352ull * 2400 &&
          layout.arrayPitch == layout.size);
    CHECK(appine_dmabuf_plane_layout(&img, &desc, VK_IMAGE_ASPECT_COLOR_BIT, &layout) && layout.rowPitch == 4352);
    CHECK(!appine_dmabuf_plane_layout(&img, &desc, VK_IMAGE_ASPECT_MEMORY_PLANE_1_BIT_EXT, &layout) &&
          layout.rowPitch == 0);
    CHECK(!appine_dmabuf_plane_layout(&img, NULL, VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT, &layout));

    CHECK(appine_dmabuf_matches(&img, &desc));
    struct appine_ahb_desc other = desc;
    other.height = 2399;
    CHECK(!appine_dmabuf_matches(&img, &other));
    other = desc;
    other.format = APPINE_AHB_B8G8R8A8_UNORM;
    CHECK(!appine_dmabuf_matches(&img, &other));
    other = desc;
    other.stride = 0;
    CHECK(!appine_dmabuf_matches(&img, &other));

    // An explicit import: the plane layout must be the AHB's.
    img.explicit_layout = true;
    img.plane = (VkSubresourceLayout){.offset = 0, .rowPitch = 4352};
    CHECK(appine_dmabuf_matches(&img, &desc));
    img.plane.rowPitch = 4320;
    CHECK(!appine_dmabuf_matches(&img, &desc));
    img.plane.rowPitch = 4352;
    img.plane.offset = 64;
    CHECK(!appine_dmabuf_matches(&img, &desc));
    img.plane.offset = 0;
    appine_dmabuf_image_requirements(&img, &reqs);
    CHECK(reqs.memoryRequirements.size == 4352ull * 2400);
    CHECK(appine_dmabuf_plane_layout(&img, NULL, VK_IMAGE_ASPECT_MEMORY_PLANE_0_BIT_EXT, &layout) &&
          layout.rowPitch == 4352);
}

static void test_allocations(void) {
    struct appine_dmabuf_image img = {0};
    VkMemoryDedicatedAllocateInfo dedicated = {.sType = VK_STRUCTURE_TYPE_MEMORY_DEDICATED_ALLOCATE_INFO};
    VkExportMemoryAllocateInfo export = {.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
                                         .pNext = &dedicated,
                                         .handleTypes = DMA_BUF};
    VkMemoryAllocateInfo info = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO, .pNext = &export};
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_IMAGE);
    CHECK(appine_dmabuf_classify(&info, false, true, NULL) == APPINE_DMABUF_INVALID);
    CHECK(appine_dmabuf_classify(&info, false, false, NULL) == APPINE_DMABUF_BUFFER);
    // Mixed or unsupported export handleTypes are rejected on modifier images and DMA_BUF allocations.
    export.handleTypes = DMA_BUF | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    CHECK(appine_dmabuf_classify(&info, false, false, NULL) == APPINE_DMABUF_INVALID);
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_INVALID);
    export.handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    CHECK(appine_dmabuf_classify(&info, false, false, NULL) == APPINE_DMABUF_NONE);
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_INVALID);
    export.handleTypes = 0;
    CHECK(appine_dmabuf_classify(&info, false, false, NULL) == APPINE_DMABUF_NONE);
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_IMAGE);
    // Memory bound to a modifier image without export still uses its AHB.
    info.pNext = &dedicated;
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_IMAGE);
    CHECK(appine_dmabuf_classify(&info, false, false, NULL) == APPINE_DMABUF_NONE);

    struct {
        VkStructureType sType;
        const void *pNext;
        uint32_t resourceId;
    } resource = {.sType = IMPORT_MEMORY_RESOURCE_INFO_MESA, .pNext = &dedicated, .resourceId = 7};
    info.pNext = &resource;
    CHECK(appine_dmabuf_classify(&info, true, true, &img) == APPINE_DMABUF_IMPORT);
    CHECK(appine_dmabuf_classify(&info, true, false, NULL) == APPINE_DMABUF_IMPORT);
    CHECK(appine_dmabuf_classify(&info, true, true, NULL) == APPINE_DMABUF_INVALID);
    CHECK(appine_dmabuf_classify(&info, false, true, &img) == APPINE_DMABUF_NONE);
    export = (VkExportMemoryAllocateInfo){.sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO,
                                          .pNext = &resource,
                                          .handleTypes = VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT};
    info.pNext = &export;
    CHECK(appine_dmabuf_classify(&info, true, false, NULL) == APPINE_DMABUF_INVALID);
    export.handleTypes = DMA_BUF | VK_EXTERNAL_MEMORY_HANDLE_TYPE_OPAQUE_FD_BIT;
    CHECK(appine_dmabuf_classify(&info, true, false, NULL) == APPINE_DMABUF_INVALID);
    export.handleTypes = DMA_BUF;
    CHECK(appine_dmabuf_classify(&info, true, false, NULL) == APPINE_DMABUF_IMPORT);

    // Duplicate import/export structs are all stripped.
    VkMemoryAllocateFlagsInfo flags = {.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_FLAGS_INFO};
    VkExportMemoryAllocateInfo export2 = {
        .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, .pNext = &flags, .handleTypes = DMA_BUF};
    struct {
        VkStructureType sType;
        const void *pNext;
        uint32_t resourceId;
    } resource2 = {.sType = IMPORT_MEMORY_RESOURCE_INFO_MESA, .pNext = &export2, .resourceId = 8};
    export = (VkExportMemoryAllocateInfo){
        .sType = VK_STRUCTURE_TYPE_EXPORT_MEMORY_ALLOCATE_INFO, .pNext = &resource2, .handleTypes = DMA_BUF};
    dedicated.pNext = &export;
    info.pNext = &resource;
    appine_dmabuf_strip_allocate_info(&info);
    CHECK(info.pNext == &dedicated && dedicated.pNext == &flags && !flags.pNext);
}

static void test_import_memory_type(void) {
    // Adreno 829's types 0-4 (from its vkjson): three device-local; then
    // visible and cached, which the guest sees as device-local only (not
    // coherent); then visible and coherent.
    const VkMemoryPropertyFlags local = VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT;
    const VkMemoryPropertyFlags visible = VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT;
    VkPhysicalDeviceMemoryProperties host = {.memoryTypeCount = 5};
    host.memoryTypes[0].propertyFlags = local;
    host.memoryTypes[1].propertyFlags = local;
    host.memoryTypes[2].propertyFlags = local;
    host.memoryTypes[3].propertyFlags = local | visible | VK_MEMORY_PROPERTY_HOST_CACHED_BIT;
    host.memoryTypes[4].propertyFlags = local | visible | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    VkPhysicalDeviceMemoryProperties guest = host;
    guest.memoryTypes[3].propertyFlags = local;
    // The guest's type when the AHB allows it.
    CHECK(appine_dmabuf_import_memory_type(0, 0x13, &guest, &host) == 0);
    CHECK(appine_dmabuf_import_memory_type(4, 0x12, &guest, &host) == 4);
    // An Adreno 829 BLOB AHB: types 0x12 for guest type 0.
    CHECK(appine_dmabuf_import_memory_type(0, 0x12, &guest, &host) == 1);
    CHECK(appine_dmabuf_import_memory_type(0, 0x06, &guest, &host) == 1);
    CHECK(appine_dmabuf_import_memory_type(1, 0x05, &guest, &host) == 0);
    // Other flags (type 4), other flags on the host only (type 3), another heap.
    CHECK(appine_dmabuf_import_memory_type(0, 0x10, &guest, &host) == UINT32_MAX);
    CHECK(appine_dmabuf_import_memory_type(0, 0x08, &guest, &host) == UINT32_MAX);
    guest.memoryTypes[2].heapIndex = host.memoryTypes[2].heapIndex = 1;
    CHECK(appine_dmabuf_import_memory_type(0, 0x04, &guest, &host) == UINT32_MAX);
    CHECK(appine_dmabuf_import_memory_type(0, 0, &guest, &host) == UINT32_MAX);
    CHECK(appine_dmabuf_import_memory_type(5, 0x1f, &guest, &host) == UINT32_MAX);
}

int main(void) {
    test_formats_and_usage();
    test_extensions();
    test_rewrite_image();
    test_rewrite_srgb();
    test_ahb_size();
    test_image_format_properties();
    test_format_properties();
    test_buffers();
    test_requirements_and_layout();
    test_import_memory_type();
    test_allocations();
    if (failures) {
        fprintf(stderr, "dmabuf_test: %d of %d checks failed\n", failures, checks);
        return 1;
    }
    printf("dmabuf_test: %d checks passed\n", checks);
    return 0;
}
