#pragma once
#include <Basic.hpp>
#include <CoreUObject_classes.hpp>
#include <atomic>
#include <cstdint>
#include <cstring>

// A UObject reference that is safe to keep past the tick it was read on.
//
// A raw UObject* held across ticks can dangle. The object may be garbage
// collected (world travel, an actor or component destroyed) and its memory
// handed to a new object, and writing through the old pointer then corrupts
// whatever lives there now. try/catch does not catch that.
//
// ObjectRef keeps the object's GObjects slot, class and name next to the
// pointer. Get() hands the pointer back only while that slot still holds the
// same object, of the same class and name, that has not been marked as garbage
// or started destroying. So a renamed object reads as gone.
//
// The garbage collector can also find an object unreachable before any of those
// marks is set. Get() refuses such an object too once the plugin has called
// ObjectRefMap::Resolve (object_ref_map.h). That narrows the window but does not
// close it: a pointer from Get() is good for now only, so hold a strong
// reference to anything that must stay alive.
//
// If a new object of
// the same class and name is later created at the same address and takes the
// same slot, Get() returns it: it is a live object of the right type, so it is
// safe to use, but it is not the one that was recorded (for a cache that has to
// tell worlds apart, see world_stamp.h). The slot table's chunks are never freed, so reading the slot is
// safe even after the object is gone, and the object itself is only touched
// once the slot says it is still there.
//
// Why not the SDK's FWeakObjectPtr: its Get() looks up ObjectIndex alone and
// never compares ObjectSerialNumber, so it returns whatever object has taken
// that slot since. A serial check would also need a serial to compare, and
// the engine only assigns one to an object the first time something takes a
// real weak pointer to it; most components never get one.
//
// Game thread only. Get() on the game thread is meant not to race a free, so
// call it there.

namespace ObjectRefDetail
{
    // Where a GObjects slot says the garbage collector found its object
    // unreachable, as (byte offset << 8) | mask. 0 = not known, and Get() does
    // not look. Set by ObjectRefMap::Resolve.
    inline std::atomic<uint32_t> unreachableBit{ 0 };

    // A template so this header also builds against a stand-in SDK whose object
    // array has no slots to read.
    template<class Objects>
    bool Unreachable(Objects& objects, int32_t index)
    {
        if constexpr (requires { objects.GetDecrytedObjPtr(); Objects::ElementsPerChunk; })
        {
            const uint32_t bit = unreachableBit.load(std::memory_order_relaxed);
            if (bit)
            {
                const auto* slot = objects.GetDecrytedObjPtr()[index / Objects::ElementsPerChunk]
                    + index % Objects::ElementsPerChunk;
                return (reinterpret_cast<const uint8_t*>(slot)[bit >> 8] & static_cast<uint8_t>(bit)) != 0;
            }
        }
        return false;
    }
}

// The inline namespace is part of the mangled name. Some plugins carry their own
// global ObjectRef with a smaller layout, and without it the linker could fold
// the inline members of the two together inside one DLL. Code still writes
// ObjectRef<T>; do not forward declare it outside this namespace.
inline namespace ObjectRefByName
{

template<typename T>
class ObjectRef
{
public:
    ObjectRef() = default;
    explicit ObjectRef(T* obj) { Set(obj); }

    // obj must be live right now (read this tick, on the game thread).
    void Set(T* obj)
    {
        m_obj   = obj;
        m_index = obj ? obj->Index : -1;
        m_class = obj ? obj->Class : nullptr;
        m_name  = obj ? NameBits(obj) : 0;
    }

    void Reset() { Set(nullptr); }

    // Same reference means the same object recorded in the same slot. This is
    // a plain field compare and does not look at the object, so a dead object
    // still equals its own reference. Compare Get() results to ask about
    // liveness.
    bool operator==(const ObjectRef& other) const
    {
        return m_obj == other.m_obj && m_index == other.m_index && m_class == other.m_class
            && m_name == other.m_name;
    }
    bool operator!=(const ObjectRef& other) const { return !(*this == other); }

    T* Get() const
    {
        if (!m_obj)
            return nullptr;

        if (SDK::UObject::GObjects->GetByIndex(m_index) != m_obj)
            return nullptr;

        if (ObjectRefDetail::Unreachable(*SDK::UObject::GObjects.operator->(), m_index))
            return nullptr;

        if (m_obj->Class != m_class || NameBits(m_obj) != m_name)
            return nullptr;

        constexpr uint32_t kDeadFlags =
            static_cast<uint32_t>(SDK::EObjectFlags::BeginDestroyed) |
            static_cast<uint32_t>(SDK::EObjectFlags::FinishDestroyed) |
            static_cast<uint32_t>(SDK::EObjectFlags::MirroredGarbage);
        if (static_cast<uint32_t>(m_obj->Flags) & kDeadFlags)
            return nullptr;

        return m_obj;
    }

private:
    static uint64_t NameBits(const T* obj)
    {
        static_assert(sizeof(obj->Name) == sizeof(uint64_t), "FName is the 8-byte index and number");
        uint64_t bits = 0;
        std::memcpy(&bits, &obj->Name, sizeof(bits));
        return bits;
    }

    T*                m_obj   = nullptr;
    int32_t           m_index = -1;
    const SDK::UClass* m_class = nullptr;
    uint64_t          m_name  = 0;
};

} // inline namespace ObjectRefByName
