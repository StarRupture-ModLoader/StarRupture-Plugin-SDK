// plugin_engine_params.h tests. A console program: the free helpers only need
// the loader's memory utilities and the container layout, so a fake allocator
// and stand-ins for the containers (stubs/Basic.hpp) are enough and no game is
// needed.
#include <Basic.hpp>
#include <plugin_interface.h>
#include <plugin_engine_params.h>

#include <cstdio>
#include <set>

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

int main()
{
	g_memory.Free = &FakeFree;
	g_memory.IsAllocatorAvailable = &FakeAvailable;
	g_hooks.Memory = &g_memory;

	TestNoAllocator();
	TestFree();

	printf("%d checks, %d failed\n", g_checks, g_failed);
	return g_failed ? 1 : 0;
}
