#pragma once

// Helpers for a UFunction's parameters: the memory in them that the game
// allocated, and parameter blocks built by the game (ReflectedBlock, below).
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
//
// A ReflectedBlock is the block ProcessEvent takes, built and destroyed by the
// game (hooks->ParamBlocks, v84). The block owns everything in it and frees it
// all, so never copy a string, array, set, map or text from a game object or
// another block into it: use SetString or SetArray, or Swap one the engine
// returned. Create, call and destroy in the same tick, on the game thread.
//
//   PluginParams::ReflectedBlock p(PluginOptParamBlocks(hooks), self, setTextFn);
//   if (!p) return;                                    // older loader or unsupported build
//   if (SDK::FText* in = p.Param<SDK::FText>("InText")) PluginParams::Swap(*in, engineText);
//   textBlock->ProcessEvent(setTextFn, p.Data());      // game thread
//   // p's destructor destroys the block

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <type_traits>

namespace SDK
{
    class UFunction;
}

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

    // Whether the game's allocator can be used through hooks.
    inline bool AllocatorReady(const IPluginHooks* hooks)
    {
        return hooks && hooks->Memory && hooks->Memory->IsAllocatorAvailable && hooks->Memory->IsAllocatorAvailable();
    }

    // Frees the array's own buffer, not what its elements own.
    template <class T>
    bool FreeEngineArray(const IPluginHooks* hooks, SDK::TArray<T>& value)
    {
        if (!AllocatorReady(hooks))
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

    // Exchanges the bytes of two values, so what each owns moves with it. This is
    // how an FString, TArray, TSet, TMap or FText the engine built moves from one
    // block into another. Only swap into a block a value whose memory the engine
    // allocated: the block frees it with the engine's allocator, so one of your own
    // (a literal-backed FString, say) crashes the game.
    template <class T>
    void Swap(T& a, T& b)
    {
        unsigned char* left = reinterpret_cast<unsigned char*>(std::addressof(a));
        unsigned char* right = reinterpret_cast<unsigned char*>(std::addressof(b));
        std::swap_ranges(left, left + sizeof(T), right);
    }

    // Replaces the array with count zeroed elements from the game's allocator and
    // returns them, freeing the old buffer. Plain elements only: what an element
    // holding a string, array or text owns would never be built or freed, and the
    // check below cannot see every such type. A count of 0 empties the array and
    // returns null. Null with nothing changed for a negative count, or when the
    // allocator is missing or out of memory.
    template <class T>
    T* SetArray(const IPluginHooks* hooks, SDK::TArray<T>& slot, int32_t count)
    {
        static_assert(std::is_trivially_copyable_v<T>, "SetArray takes plain elements only");
        if (count < 0 || !AllocatorReady(hooks))
            return nullptr;
        void* data = nullptr;
        if (count)
        {
            const size_t bytes = static_cast<size_t>(count) * sizeof(T);
            data = hooks->Memory->Alloc(bytes, static_cast<uint32_t>(alignof(T)));
            if (!data)
                return nullptr;
            std::memset(data, 0, bytes);
        }
        FreeEngineArray(hooks, slot);
        reinterpret_cast<RawArray&>(slot) = RawArray{ data, count, count };
        return static_cast<T*>(data);
    }

    // Replaces the string with the game allocator's copy of text, freeing the old
    // one. Null or empty text leaves the string empty. False with nothing changed
    // when the allocator is missing or out of memory.
    inline bool SetString(const IPluginHooks* hooks, SDK::FString& slot, const wchar_t* text)
    {
        if (!AllocatorReady(hooks))
            return false;
        // An FString's count includes the terminator.
        const int32_t count = text && *text ? static_cast<int32_t>(std::wcslen(text)) + 1 : 0;
        // Copied before the old buffer is freed: text may point into it.
        SDK::TArray<wchar_t> copy;
        wchar_t* data = SetArray(hooks, copy, count);
        if (count && !data)
            return false;
        if (data)
            std::memcpy(data, text, count * sizeof(wchar_t));
        FreeEngineString(hooks, slot);
        Swap(static_cast<SDK::TArray<wchar_t>&>(slot), copy);
        return true;
    }

    // A UFunction's parameter block, built by the game and destroyed with
    // everything in it when this goes out of scope. Game thread only.
    class ReflectedBlock
    {
    public:
        // False when api is null (an older loader) or the block could not be
        // created; the loader logs why.
        ReflectedBlock(IPluginParamBlocks* api, const IPluginSelf* self, SDK::UFunction* function)
            : m_api(api), m_self(self), m_block(api ? api->Create(self, function) : nullptr)
        {
        }

        ReflectedBlock(const ReflectedBlock&) = delete;
        ReflectedBlock& operator=(const ReflectedBlock&) = delete;

        ReflectedBlock(ReflectedBlock&& other) noexcept
            : m_api(other.m_api), m_self(other.m_self), m_block(other.m_block)
        {
            other.m_block = nullptr;
        }

        ReflectedBlock& operator=(ReflectedBlock&& other) noexcept
        {
            if (this != &other)
            {
                if (m_block)
                    m_api->Destroy(m_self, m_block);
                m_api = other.m_api;
                m_self = other.m_self;
                m_block = other.m_block;
                other.m_block = nullptr;
            }
            return *this;
        }

        ~ReflectedBlock()
        {
            if (m_block)
                m_api->Destroy(m_self, m_block);
        }

        explicit operator bool() const { return m_block != nullptr; }

        // The block to pass to ProcessEvent.
        void* Data() const { return m_block; }

        // The named parameter ("ReturnValue" for the return value). Null for an
        // unknown name, or when its size in this game build is not sizeof(T).
        template <class T>
        T* Param(const char* name) const
        {
            if (!m_block)
                return nullptr;
            uint32_t size = 0;
            void* param = m_api->GetParam(m_block, name, &size);
            return size == sizeof(T) ? static_cast<T*>(param) : nullptr;
        }

    private:
        IPluginParamBlocks* m_api;
        const IPluginSelf*  m_self;
        void*               m_block;
    };
}
