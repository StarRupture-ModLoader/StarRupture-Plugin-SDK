#pragma once
// Stand-in for the Dumper-7 Basic.hpp and the parts of CoreUObject and the
// container header that include/plugin_map.h touches, so the tests build
// without the game SDK. Names, members and signatures match the real SDK.
// STUB_NO_RUNTIME_OVERRIDES stands for a Game SDK without the runtime overrides.
#ifndef STUB_NO_RUNTIME_OVERRIDES
#define SDK_RUNTIME_OVERRIDES 1
#endif
#include <cstdint>
#include <string>
#include <vector>

namespace SDK
{
	using int32 = int32_t;
	using int64 = int64_t;
	using uint32 = uint32_t;
	using uint64 = uint64_t;

	namespace Offsets
	{
		constexpr int32 GObjects = 0x100;
		constexpr int32 AppendString = 0x200;
		constexpr int32 GWorld = 0x300;
	}

	namespace InSDKUtils
	{
		inline uintptr_t GetImageBase() { return 0; }
#ifdef SDK_RUNTIME_OVERRIDES
		inline void* const* GWorldOverride = nullptr;
#endif
	}

	enum class EClassCastFlags : uint64
	{
		None = 0x0000000000000000,
		Enum = 0x0000000000000004,
		Struct = 0x0000000000000010,
	};

	enum class EObjectFlags : uint32
	{
		NoFlags = 0x00000000,
		BeginDestroyed = 0x00008000,
		FinishDestroyed = 0x00010000,
		MirroredGarbage = 0x40000000,
	};

	// A game TArray: the data pointer, then Num and Max.
	template <typename ArrayElementType>
	class TArray
	{
	protected:
		ArrayElementType* Data = nullptr;
		int32 NumElements = 0;
		int32 MaxElements = 0;

	public:
		TArray() = default;
		TArray(ArrayElementType* data, int32 num) : Data(data), NumElements(num), MaxElements(num) {}

		inline int32 Num() const { return NumElements; }
		inline const ArrayElementType* GetDataPtr() const { return Data; }
		inline bool IsValidIndex(int32 Index) const { return Data && Index >= 0 && Index < NumElements; }
		inline ArrayElementType& operator[](int32 Index) { return Data[Index]; }
		inline const ArrayElementType& operator[](int32 Index) const { return Data[Index]; }
	};

	template <typename KeyType, typename ValueType>
	class TPair
	{
	public:
		KeyType First;
		ValueType Second;
		TPair(KeyType Key, ValueType Value) : First(Key), Second(Value) {}
	};

	// The name table behind FName::ToString.
	class FName
	{
	public:
		int32  ComparisonIndex = 0;
		uint32 Number = 0;

		FName() = default;
		explicit FName(const std::string& text)
		{
			auto& table = Table();
			for (size_t i = 0; i < table.size(); ++i)
				if (table[i] == text)
				{
					ComparisonIndex = static_cast<int32>(i);
					return;
				}
			table.push_back(text);
			ComparisonIndex = static_cast<int32>(table.size() - 1);
		}

		std::string ToString() const { return Table()[ComparisonIndex]; }

		static void InitManually(void*) {}

	private:
		static std::vector<std::string>& Table()
		{
			static std::vector<std::string> table{ "None" };
			return table;
		}
	};

	class UClass;
	class UObject;

	struct FUObjectItem
	{
		UObject* Object;
		uint8_t  Pad_8[0x10];
	};

	class TUObjectArray
	{
	public:
		static constexpr int32 ElementsPerChunk = 0x10000;
		FUObjectItem** GetDecrytedObjPtr() const { return nullptr; }
		UObject* GetByIndex(int32) const { return nullptr; }
	};

	class TUObjectArrayWrapper
	{
	public:
		std::vector<UObject*> Objects;
		TUObjectArray Array;
		TUObjectArray* operator->() { return &Array; }
		void InitManually(void*) {}
	};

	class UObject
	{
	public:
		int32           Index = -1;
		UClass*         Class = nullptr;
		EObjectFlags    Flags = EObjectFlags::NoFlags;
		FName           Name;
		EClassCastFlags CastFlags = EClassCastFlags::None;

		static inline TUObjectArrayWrapper GObjects;

		std::string GetName() const { return Name.ToString(); }
		bool HasTypeFlag(EClassCastFlags Required) const
		{
			return Required == EClassCastFlags::None
				|| (static_cast<uint64>(CastFlags) & static_cast<uint64>(Required)) != 0;
		}

		// Walks every object, like the SDK's FindObjectFastImpl.
		template <typename UEType = UObject>
		static UEType* FindObjectFast(const std::string& Name, EClassCastFlags RequiredType = EClassCastFlags::None)
		{
			for (UObject* Object : GObjects.Objects)
				if (Object && Object->HasTypeFlag(RequiredType) && Object->GetName() == Name)
					return static_cast<UEType*>(Object);
			return nullptr;
		}
	};

	class UEnum : public UObject
	{
	public:
		TArray<TPair<FName, int64>> Names;
	};
}
