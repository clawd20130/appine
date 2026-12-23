// <vulkan/vulkan.h> for host builds of decoder_test.c: the Venus protocol's
// Vulkan headers plus the Android part the decoder uses.
#ifndef APPINE_TEST_VULKAN_H
#define APPINE_TEST_VULKAN_H

#include "venus-protocol/vulkan_core.h"
#ifdef VK_USE_PLATFORM_ANDROID_KHR
#include "vulkan_android.h"
#endif

#endif
