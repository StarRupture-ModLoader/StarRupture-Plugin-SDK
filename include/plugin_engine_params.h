#pragma once

// Helpers for the memory in a UFunction's parameters that the game allocated.
//
// Include after plugin_interface.h and the Game-SDK headers.
//
// An FString or TArray the game hands you (a ReturnValue, an out parameter) is
// yours to free: the Game-SDK's types have no destructor. Free it with the
// helpers below, which use the game's own allocator (hooks->Memory).
//
//   SDK::FString name = subsystem->GetPlayerName();
//   ... use name ...
//   PluginParams::FreeEngineString(self->hooks, name);
//
// Only for memory the engine allocated and handed to you. Never a literal, your
// own buffer, or a copy of a game object's member: the object still owns that.
// Any thread. Each helper returns false and changes nothing when hooks, the
// memory utilities or the allocator are not there. Otherwise it frees what the
// value holds and empties it, so a second call does nothing.

#include <cstdint>

namespace PluginParams
{
    // A TArray's three fields, which the Game-SDK keeps protected.
    struct RawArray
    {
        void*   data;
        int32_t num;
        int32_t max;
    };
    static_assert(sizeof(RawArray) == sizeof(SDK::TArray<uint8_t>), "RawArray must match the Game-SDK's TArray");

    // Frees the array's own buffer, not what its elements own.
    template <class T>
    bool FreeEngineArray(const IPluginHooks* hooks, SDK::TArray<T>& value)
    {
        if (!hooks || !hooks->Memory || !hooks->Memory->IsAllocatorAvailable || !hooks->Memory->IsAllocatorAvailable())
            return false;
        RawArray& raw = reinterpret_cast<RawArray&>(value);
        if (raw.data)
            hooks->Memory->Free(raw.data);
        raw = RawArray{};
        return true;
    }

    inline bool FreeEngineString(const IPluginHooks* hooks, SDK::FString& value)
    {
        return FreeEngineArray(hooks, static_cast<SDK::TArray<wchar_t>&>(value));
    }

    // Each string, then the array.
    inline bool FreeEngineStringArray(const IPluginHooks* hooks, SDK::TArray<SDK::FString>& value)
    {
        const RawArray& raw = reinterpret_cast<const RawArray&>(value);
        SDK::FString* strings = static_cast<SDK::FString*>(raw.data);
        for (int32_t i = 0; strings && i < raw.num; ++i)
        {
            if (!FreeEngineString(hooks, strings[i]))
                return false;
        }
        return FreeEngineArray(hooks, value);
    }
}
