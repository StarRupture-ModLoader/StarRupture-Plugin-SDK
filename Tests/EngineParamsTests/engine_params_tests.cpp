// plugin_engine_params.h tests. A console program: the helpers only need the
// loader's memory utilities, its param block table and the container layout, so
// fakes for the first two and stand-ins for the types (stubs/Basic.hpp) are
// enough and no game is needed.
#include <Basic.hpp>
#include <plugin_interface.h>
#include <plugin_engine_params.h>

#include <cstdio>
#include <cstring>
#include <cwchar>
#include <set>
#include <type_traits>
#include <utility>

using namespace SDK;

static int g_checks = 0;
static int g_failed = 0;

static void Check(bool ok, const char* what)
{
	++g_checks;
	if (!ok)
	{
		++g_failed;
		printf("    FAIL %s\n", what);
	}
}

// The game's allocator: what is still allocated, and frees of anything else.
static std::set<void*> g_live;
static int  g_badFrees = 0;
static bool g_available = true;

static bool g_outOfMemory = false;

static void* Allocate(size_t bytes)
{
	void* ptr = ::operator new(bytes);
	g_live.insert(ptr);
	return ptr;
}

static void FakeFree(void* ptr)
{
	if (!g_live.erase(ptr))
	{
		++g_badFrees;
		return;
	}
	::operator delete(ptr);
}

static bool FakeAvailable() { return g_available; }

static void* FakeAlloc(size_t bytes, uint32_t)
{
	return g_outOfMemory ? nullptr : Allocate(bytes);
}

static FString MakeString()
{
	return FString(static_cast<wchar_t*>(Allocate(8 * sizeof(wchar_t))), 4, 8);
}

template <class T>
static bool IsEmpty(const TArray<T>& value)
{
	return !value.GetDataPtr() && value.Num() == 0 && value.Max() == 0;
}

static IPluginMemoryUtils g_memory{};
static IPluginHooks       g_hooks{};

static void TestNoAllocator()
{
	printf("Without an allocator\n");
	FString text = MakeString();
	TArray<int32> numbers(static_cast<int32*>(Allocate(16)), 2, 4);
	TArray<FString> strings(static_cast<FString*>(Allocate(sizeof(FString))), 1, 1);
	const_cast<FString&>(strings.GetDataPtr()[0]) = MakeString();
	const size_t before = g_live.size();

	IPluginHooks noMemory{};
	Check(!PluginParams::FreeEngineString(nullptr, text), "null hooks");
	Check(!PluginParams::FreeEngineString(&noMemory, text), "no memory utilities");
	g_available = false;
	Check(!PluginParams::FreeEngineString(&g_hooks, text), "an unavailable allocator");
	Check(!PluginParams::FreeEngineArray(&g_hooks, numbers), "for an array too");
	Check(!PluginParams::FreeEngineStringArray(&g_hooks, strings), "and a string array");
	g_available = true;

	Check(g_live.size() == before, "nothing was freed");
	Check(text.Num() == 4 && numbers.Num() == 2 && strings.Num() == 1 && strings.GetDataPtr()[0].Num() == 4, "and nothing changed");

	Check(PluginParams::FreeEngineString(&g_hooks, text), "freed once the allocator is there");
	Check(PluginParams::FreeEngineArray(&g_hooks, numbers), "so is the array");
	Check(PluginParams::FreeEngineStringArray(&g_hooks, strings), "and the string array");
}

static void TestFree()
{
	printf("Free helpers\n");
	FString text = MakeString();
	Check(PluginParams::FreeEngineString(&g_hooks, text) && IsEmpty(text) && g_live.empty(), "a string is freed and emptied");
	Check(PluginParams::FreeEngineString(&g_hooks, text) && g_badFrees == 0, "a second call frees nothing");

	TArray<int32> numbers(static_cast<int32*>(Allocate(16)), 2, 4);
	Check(PluginParams::FreeEngineArray(&g_hooks, numbers) && IsEmpty(numbers) && g_live.empty(), "an array is freed and emptied");
	Check(PluginParams::FreeEngineArray(&g_hooks, numbers) && g_badFrees == 0, "twice is safe");

	TArray<int32> slackOnly(static_cast<int32*>(Allocate(16)), 0, 4);
	Check(PluginParams::FreeEngineArray(&g_hooks, slackOnly) && g_live.empty(), "an empty array with a buffer is freed");

	FString* elements = static_cast<FString*>(Allocate(3 * sizeof(FString)));
	new (&elements[0]) FString(MakeString());
	new (&elements[1]) FString();
	new (&elements[2]) FString(MakeString());
	TArray<FString> strings(elements, 3, 3);
	Check(PluginParams::FreeEngineStringArray(&g_hooks, strings) && IsEmpty(strings), "a string array is emptied");
	Check(g_live.empty() && g_badFrees == 0, "each string and the array are freed once");
	Check(PluginParams::FreeEngineStringArray(&g_hooks, strings) && g_badFrees == 0, "twice is safe");
}

static void TestSwap()
{
	printf("Swap\n");
	FString a = MakeString();
	FString b;
	const wchar_t* data = a.GetDataPtr();
	PluginParams::Swap(a, b);
	Check(IsEmpty(a) && b.GetDataPtr() == data && b.Num() == 4 && b.Max() == 8, "a string moves whole");
	PluginParams::Swap(b, b);
	Check(b.GetDataPtr() == data && b.Num() == 4, "swapping with itself changes nothing");
	PluginParams::FreeEngineString(&g_hooks, b);

	FText one{}, two{};
	memset(one.Bytes, 1, sizeof(one.Bytes));
	memset(two.Bytes, 2, sizeof(two.Bytes));
	PluginParams::Swap(one, two);
	Check(one.Bytes[0] == 2 && one.Bytes[15] == 2 && two.Bytes[0] == 1 && two.Bytes[15] == 1, "every byte of a text");

	TSet set{};
	TSet emptySet{};
	set.Bytes[sizeof(set.Bytes) - 1] = 7;
	PluginParams::Swap(set, emptySet);
	Check(emptySet.Bytes[sizeof(set.Bytes) - 1] == 7 && set.Bytes[sizeof(set.Bytes) - 1] == 0, "and of a set");

	TMap map{};
	TMap emptyMap{};
	map.Bytes[sizeof(map.Bytes) - 1] = 9;
	PluginParams::Swap(map, emptyMap);
	Check(emptyMap.Bytes[sizeof(map.Bytes) - 1] == 9 && map.Bytes[sizeof(map.Bytes) - 1] == 0, "and of a map");
}

static void TestSetString()
{
	printf("SetString\n");
	FString slot;
	Check(PluginParams::SetString(&g_hooks, slot, L"abc") && slot.Num() == 4 && slot.Max() == 4, "the count includes the terminator");
	Check(slot.GetDataPtr() && wcscmp(slot.GetDataPtr(), L"abc") == 0 && g_live.size() == 1, "a copy is allocated");
	Check(PluginParams::SetString(&g_hooks, slot, L"longer") && wcscmp(slot.GetDataPtr(), L"longer") == 0 && g_live.size() == 1, "the old one is freed");
	Check(PluginParams::SetString(&g_hooks, slot, slot.GetDataPtr() + 3) && wcscmp(slot.GetDataPtr(), L"ger") == 0, "text may point into the slot");

	Check(!PluginParams::SetString(nullptr, slot, L"x"), "null hooks");
	g_available = false;
	Check(!PluginParams::SetString(&g_hooks, slot, L"x"), "an unavailable allocator");
	g_available = true;
	g_outOfMemory = true;
	Check(!PluginParams::SetString(&g_hooks, slot, L"x"), "out of memory");
	g_outOfMemory = false;
	Check(wcscmp(slot.GetDataPtr(), L"ger") == 0 && g_live.size() == 1, "failures change nothing");

	Check(PluginParams::SetString(&g_hooks, slot, L"") && IsEmpty(slot) && g_live.empty(), "empty text empties the string");
	PluginParams::SetString(&g_hooks, slot, L"x");
	Check(PluginParams::SetString(&g_hooks, slot, nullptr) && IsEmpty(slot) && g_live.empty() && g_badFrees == 0, "so does null");
}

static void TestSetArray()
{
	printf("SetArray\n");
	TArray<int32> slot(static_cast<int32*>(Allocate(16)), 2, 4);
	int32* data = PluginParams::SetArray(&g_hooks, slot, 3);
	Check(data && slot.GetDataPtr() == data && slot.Num() == 3 && slot.Max() == 3, "the array has the new elements");
	Check(data && data[0] == 0 && data[2] == 0 && g_live.size() == 1, "zeroed, and the old buffer is freed");

	Check(!PluginParams::SetArray(&g_hooks, slot, -1), "a negative count");
	Check(!PluginParams::SetArray(nullptr, slot, 2), "null hooks");
	g_outOfMemory = true;
	Check(!PluginParams::SetArray(&g_hooks, slot, 2), "out of memory");
	g_outOfMemory = false;
	Check(slot.GetDataPtr() == data && slot.Num() == 3 && g_live.size() == 1, "failures change nothing");

	Check(!PluginParams::SetArray(&g_hooks, slot, 0) && IsEmpty(slot) && g_live.empty() && g_badFrees == 0, "a count of 0 empties it");
}

// The loader's param block table: one 4-byte parameter, "Value".
static int   g_created = 0;
static int   g_destroyed = 0;
static int   g_badDestroys = 0;
static bool  g_createFails = false;
static std::set<void*> g_blocks;

static void* FakeCreate(const IPluginSelf*, void*)
{
	if (g_createFails)
		return nullptr;
	++g_created;
	void* block = new int32(0);
	g_blocks.insert(block);
	return block;
}

static void* FakeGetParam(void* block, const char* name, uint32_t* outSize)
{
	if (!g_blocks.count(block) || strcmp(name, "Value") != 0)
		return nullptr;
	if (outSize)
		*outSize = sizeof(int32);
	return block;
}

static bool FakeDestroy(const IPluginSelf*, void* block)
{
	if (!g_blocks.erase(block))
	{
		++g_badDestroys;
		return false;
	}
	++g_destroyed;
	delete static_cast<int32*>(block);
	return true;
}

static IPluginParamBlocks g_paramBlocks{ nullptr, &FakeCreate, &FakeGetParam, &FakeDestroy };

static_assert(!std::is_copy_constructible_v<PluginParams::ReflectedBlock>, "ReflectedBlock must not copy");
static_assert(!std::is_copy_assignable_v<PluginParams::ReflectedBlock>, "ReflectedBlock must not copy");

static void TestReflectedBlock()
{
	printf("ReflectedBlock\n");
	UFunction function;

	{
		PluginParams::ReflectedBlock block(nullptr, nullptr, &function);
		Check(!block && !block.Data() && !block.Param<int32>("Value"), "a null API leaves it false");
	}
	g_createFails = true;
	{
		PluginParams::ReflectedBlock block(&g_paramBlocks, nullptr, &function);
		Check(!block && !block.Param<int32>("Value"), "so does a failed Create");
	}
	g_createFails = false;
	Check(g_destroyed == 0 && g_badDestroys == 0, "and nothing is destroyed");

	{
		PluginParams::ReflectedBlock block(&g_paramBlocks, nullptr, &function);
		Check(block && block.Data(), "a block is created");
		Check(block.Param<int32>("Value") == block.Data(), "a parameter of the right size");
		Check(!block.Param<uint8_t>("Value") && !block.Param<int64_t>("Value"), "a size mismatch is refused");
		Check(!block.Param<int32>("Other"), "an unknown name");
	}
	Check(g_created == 1 && g_destroyed == 1, "destroyed once");

	{
		PluginParams::ReflectedBlock first(&g_paramBlocks, nullptr, &function);
		void* data = first.Data();
		PluginParams::ReflectedBlock second(std::move(first));
		Check(!first && second.Data() == data, "moving takes the block");
	}
	Check(g_created == 2 && g_destroyed == 2 && g_badDestroys == 0, "the moved-from one destroys nothing");

	{
		PluginParams::ReflectedBlock first(&g_paramBlocks, nullptr, &function);
		PluginParams::ReflectedBlock second(&g_paramBlocks, nullptr, &function);
		void* data = second.Data();
		first = std::move(second);
		Check(g_destroyed == 3 && first.Data() == data && !second, "assigning destroys the block it held");
		PluginParams::ReflectedBlock& same = first;
		first = std::move(same);
		Check(g_destroyed == 3 && first.Data() == data, "assigning to itself keeps it");
	}
	Check(g_created == 4 && g_destroyed == 4 && g_badDestroys == 0 && g_blocks.empty(), "each destroyed exactly once");
}

int main()
{
	g_memory.Alloc = &FakeAlloc;
	g_memory.Free = &FakeFree;
	g_memory.IsAllocatorAvailable = &FakeAvailable;
	g_hooks.Memory = &g_memory;

	TestNoAllocator();
	TestFree();
	TestSwap();
	TestSetString();
	TestSetArray();
	TestReflectedBlock();

	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
