#pragma once
#include <plugin_interface.h>
#include <Basic.hpp>
#include <CoreUObject_classes.hpp>
#include <plugin_map.h>
#include <object_ref.h>

// Has ObjectRef<T>::Get() refuse an object the garbage collector has found
// unreachable. Where that is recorded differs by game build, so the loader
// supplies it. Call once, in OnPluginLoadHooks:
//
//   ObjectRefMap::Resolve(scanner, self);
//
// Without the call, or where the loader has no row for the running build,
// Get() works as it did. The loader then reports the feature below as off and
// the plugin still loads. Needs plugin interface 73 (plugin_map.h, which this
// header includes, calls the v73 DeclareFeature).
//
// The loader lists the check as a feature, but a server turning that feature
// off does not stop Get() checking: skipping it is never the safer choice.
namespace ObjectRefMap
{
    // Get() reads the slot through these; without them it would silently not look.
    static_assert(requires(SDK::TUObjectArray& objects) { objects.GetDecrytedObjPtr(); SDK::TUObjectArray::ElementsPerChunk; },
        "this Game SDK does not expose the object array's slots");

    // True when Get() now checks.
    inline bool Resolve(IPluginHookScanner* scanner, const IPluginSelf* self)
    {
        // Another module of this DLL may have called already, and the loader
        // refuses a second declaration of the feature.
        if (ObjectRefDetail::unreachableBit.load(std::memory_order_relaxed) != 0)
            return true;

        static PluginMap::Feature feature{ "object-ref-check", "Extra check on remembered game objects",
            { "FUObjectItem::Unreachable" }, {} };
        PluginBitField field{ { "FUObjectItem::Unreachable", "FUObjectItem", "Unreachable",
            PLUGIN_FIELD_NATIVE | PLUGIN_FIELD_BITFIELD, 1, -1 } };

        // Declared first: a key no feature lists refuses the whole plugin when it misses.
        if (!PluginMap::DeclareFeature(scanner, self, feature) || !PluginMap::ResolveField(scanner, self, field))
            return false;

        // One bit inside the slot, or Get() does not look.
        const uint32_t mask = field.boolMask;
        if (field.offset < 0 || field.offset >= static_cast<int32_t>(sizeof(SDK::FUObjectItem))
            || mask == 0 || (mask & (mask - 1)) != 0)
            return false;

        ObjectRefDetail::unreachableBit.store(static_cast<uint32_t>(field.offset) << 8 | mask, std::memory_order_relaxed);
        return true;
    }
}
