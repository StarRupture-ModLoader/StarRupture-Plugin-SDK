#pragma once
// Stand-in for the Dumper-7 Basic.hpp, with only what include/object_ref.h
// touches, so the tests build without the game SDK. Member names and the
// GObjects access path match the real SDK.
#include <cstdint>
#include <vector>

namespace SDK
{
	using int32 = int32_t;

	enum class EObjectFlags : uint32_t
	{
		NoFlags = 0x00000000,
		BeginDestroyed = 0x00008000,
		FinishDestroyed = 0x00010000,
		MirroredGarbage = 0x40000000,
	};

	class UClass;
	class UObject;

	// A slot: the object and the collector's flags, laid out as the engine's.
	struct FUObjectItem
	{
		UObject* Object = nullptr;
		uint8_t  Pad_8[0x10] = {};
	};

	// Chunked like TUObjectArray, with small chunks so a test can cross one.
	class TUObjectArray
	{
	public:
		static constexpr int32 ElementsPerChunk = 4;

		std::vector<std::vector<FUObjectItem>> Chunks;
		std::vector<FUObjectItem*>             ChunkPointers;

		// The slot, growing the table to hold it.
		FUObjectItem& Slot(const int32 Index)
		{
			while (static_cast<int32>(Chunks.size()) <= Index / ElementsPerChunk)
			{
				Chunks.emplace_back(ElementsPerChunk);
				ChunkPointers.clear();
				for (auto& chunk : Chunks)
					ChunkPointers.push_back(chunk.data());
			}
			return Chunks[Index / ElementsPerChunk][Index % ElementsPerChunk];
		}

		FUObjectItem** GetDecrytedObjPtr() const
		{
			return const_cast<FUObjectItem**>(ChunkPointers.data());
		}

		UObject* GetByIndex(const int32 Index) const
		{
			if (Index < 0 || Index >= static_cast<int32>(Chunks.size()) * ElementsPerChunk)
				return nullptr;
			return ChunkPointers[Index / ElementsPerChunk][Index % ElementsPerChunk].Object;
		}
	};

	class TUObjectArrayWrapper
	{
	public:
		TUObjectArray Array;
		TUObjectArray* operator->() { return &Array; }
	};

	struct FName
	{
		int32 ComparisonIndex = 0;
		uint32_t Number = 0;
	};

	class UObject
	{
	public:
		int32        Index = -1;
		UClass*      Class = nullptr;
		EObjectFlags Flags = EObjectFlags::NoFlags;
		FName        Name;

		static inline TUObjectArrayWrapper GObjects;
	};

	class UClass : public UObject {};
	class UWorld : public UObject {};
}
