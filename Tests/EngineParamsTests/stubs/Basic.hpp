#pragma once
// Stand-in for the parts of the Dumper-7 containers that
// include/plugin_engine_params.h touches, so the tests build without the game
// SDK. Names and layout match the real SDK: the data pointer, then Num and Max,
// all protected, and FString a TArray of wchar_t.
#include <cstdint>

namespace SDK
{
	using int32 = int32_t;

	template <typename ArrayElementType>
	class TArray
	{
	protected:
		ArrayElementType* Data = nullptr;
		int32 NumElements = 0;
		int32 MaxElements = 0;

	public:
		TArray() = default;
		TArray(ArrayElementType* data, int32 num, int32 max) : Data(data), NumElements(num), MaxElements(max) {}

		inline int32 Num() const { return NumElements; }
		inline int32 Max() const { return MaxElements; }
		inline const ArrayElementType* GetDataPtr() const { return Data; }
	};

	class FString : public TArray<wchar_t>
	{
	public:
		using TArray::TArray;
	};
}
