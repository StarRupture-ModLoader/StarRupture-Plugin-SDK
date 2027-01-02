// Tests for rule3-check.mjs. Run: node --test tools/rule3-check.test.mjs
// Builds a tiny fake Dumper-7 SDK and a fake plugin in a temp dir for each case.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { check, main, formatFinding, listSources, applyAllow, stripNonCode, blankDevRowFallback, declaresMigrated, loadAllow, EXIT_OK, EXIT_USAGE, EXIT_VIOLATION } from './rule3-check.mjs';

const member = (type, name, off) => `\t${type.padEnd(45)} ${name};`.padEnd(70) + ` // 0x${off.toString(16).padStart(4, '0')}(0x0008)(ZeroConstructor)`;

const CHIMERA = [
  '// Class Chimera.CrHealth',
  'class UCrHealth final : public UObject',
  '{',
  'public:',
  member('float', 'CurrentHealth', 0x40),
  member('UCrHealth*', 'Owner', 0x60),
  member('bool', 'bGameOnlyBitfield', 0x64),
  member('void*', 'Images', 0x68),
  member('int32', 'SocketList', 0x78),
  member('void*', 'PayloadData', 0x70),
  member('int32', 'Revision', 0x50),
  member('bool', 'bGameOnlyFlag', 0x44),
  member('struct FCrItem', 'Held', 0x48),
  member('TArray<struct FCrItem>', 'Items', 0x58),
  '\tclass UCrHealth* GetSelf() const;',
  '};',
  '',
  'class UCrMixin : public UObject',
  '{',
  'public:',
  member('int32', 'MixinRevision', 0x10),
  '};',
  '',
  'class UCrMultiBase final : public UCrHealth, public ICrThingInterface, public UCrMixin, public MIPad::Pad<0x8, 0x360>',
  '{',
  'public:',
  member('int32', 'MultiValue', 0x90),
  '};',
  '',
  'struct FCrItem final',
  '{',
  'public:',
  member('int32', 'Count', 0x0),
  '};',
  '',
].join('\n');

const ENGINE = [
  'class UEngineThing : public UObject',
  '{',
  'public:',
  member('float', 'MaxWalkSpeed', 0x100),
  member('bool', 'bGameOnlyFlag', 0x104), // same name on an engine class: not a suspect
  member('bool', 'bIsCrouched', 0x10c),
  member('UObject*', 'Owner', 0x108),
  '};',
  '',
  'class UEngineMultiBase final : public UObject, public IEngineInterfaceA, public IEngineInterfaceB',
  '{',
  'public:',
  member('int32', 'SocketList', 0x20),
  '};',
  '',
].join('\n');

const NETCORE = [
  'class UNetCoreThing : public UObject',
  '{',
  'public:',
  member('int32', 'NetCoreValue', 0x20),
  '};',
  '',
].join('\n');

const PARAMETERS = [
  'SDK_NAMESPACE_START',
  'SDK_PARAM_NAMESPACE_START',
  '',
  '// Function Chimera.CrHealth.Heal',
  'struct CrHealth_Heal final',
  '{',
  'public:',
  member('int32', 'Amount', 0x0),
  '};',
  '',
  '// Function Chimera.CrHealth.Query',
  'struct CrHealth_Query final',
  '{',
  'public:',
  member('bool', 'ReturnValue', 0x0),
  '};',
  '',
].join('\n');

const ALLOW = {
  gamePackages: [{ pattern: '^Chimera', reason: 'game code' }],
  enginePackages: [{ names: ['Engine', 'CoreUObject', 'NetCore'], reason: 'engine layout' }],
  exceptions: [],
};

function fixture(files, { allow = ALLOW } = {}) {
  const root = mkdtempSync(join(tmpdir(), 'rule3-'));
  const sdk = join(root, 'SDK');
  const src = join(root, 'src');
  mkdirSync(sdk);
  mkdirSync(src);
  writeFileSync(join(sdk, 'Chimera_classes.hpp'), CHIMERA);
  writeFileSync(join(sdk, 'Engine_classes.hpp'), ENGINE);
  writeFileSync(join(sdk, 'NetCore_classes.hpp'), NETCORE);
  writeFileSync(join(sdk, 'Chimera_parameters.hpp'), PARAMETERS);
  for (const [name, body] of Object.entries(files)) writeFileSync(join(src, name), body);
  const allowFile = join(root, 'allow.json');
  writeFileSync(allowFile, JSON.stringify(allow));
  return { root, sdk, src, allowFile, done: () => rmSync(root, { recursive: true, force: true }) };
}

function run(files, opts = {}) {
  const f = fixture(files, opts);
  try {
    return check({ plugin: 'Fake', sdkDir: f.sdk, sources: [f.src], allowFile: f.allowFile,
      mode: opts.mode ?? 'report', operationStats: opts.operationStats ?? null });
  } finally { f.done(); }
}

const kinds = (r) => r.findings.map((x) => x.kind);

test('qualified calls do not become method owners and ownership indexing scales linearly', () => {
  const measurements = [];
  for (const calls of [40, 80, 160, 320, 640]) {
    const operationStats = {};
    const expr = Array.from({ length: calls }, () => 'N::GetValue()').join(' + ');
    const commaExpr = Array.from({ length: calls }, () => 'N::GetValue()').join(', ');
    const result = run({ 'calls.cpp': [
      `void f() { auto sum = ${expr}; N::GetValue(); }`,
      `void g() { ${commaExpr}; }`,
    ].join('\n') }, { operationStats });
    assert.deepEqual(result.findings, []);
    assert.equal(operationStats.scanFiles, 2);
    assert.equal(operationStats.qualifiedMethodHeaders ?? 0, 0);
    assert.equal(operationStats.ownerAssignments ?? 0, 0);
    assert.equal(operationStats.declarationTailChecks, calls * 2 + 1);
    assert.ok(operationStats.ownerCandidateVisits <= operationStats.ownerSweepVisits);
    measurements.push(operationStats.ownerCandidateVisits + operationStats.ownerSweepVisits +
      (operationStats.qualifiedNameVisits ?? 0) + operationStats.declarationTailChecks);
  }
  for (let i = 1; i < measurements.length; i++)
    assert.ok(measurements[i] <= measurements[i - 1] * 2.1,
      `owner index work grew superlinearly: ${measurements.join(', ')}`);
});

test('each file is scanned twice, or three times when it references a type declared later', () => {
  const plain = {};
  run({ 'a.cpp': 'void f() {}\n', 'b.cpp': 'void g() {}\n' }, { operationStats: plain });
  assert.equal(plain.scanFiles, 4);
  const forward = {};
  run({ 'a.cpp': 'void f(Later* l) {}\nstruct Later {};\n', 'b.cpp': 'void g() {}\n' }, { operationStats: forward });
  assert.equal(forward.scanFiles, 5);
});

test('qualified method declaration still supplies owner context to parameters', () => {
  const operationStats = {};
  const r = run({ 'qualified.cpp': [
    'namespace Outer {',
    '  struct Reader { struct Nested { SDK::UCrHealth* target; }; void Read(Nested*); };',
    '  void Reader::Read(Nested* input) { auto* owner = input->target->Owner; }',
    '}',
  ].join('\n') }, { operationStats });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(operationStats.qualifiedMethodHeaders, 1);
  assert.ok(operationStats.ownerAssignments > 0);
});

test('qualified function-try-block headers keep their owner context', () => {
  const operationStats = {};
  const r = run({ 'qualified-try.cpp': [
    'namespace Outer {',
    '  struct Reader { struct Nested { SDK::UCrHealth* target; }; void Read(Nested*); };',
    '  void Reader::Read(Nested* input) try { auto* owner = input->target->Owner; } catch (...) {}',
    '}',
  ].join('\n') }, { operationStats });
  assert.equal(operationStats.qualifiedMethodHeaders, 1);
  assert.deepEqual(kinds(r), ['member']);
});

test('out-of-class constructor initializer keeps owner context for game members', () => {
  const operationStats = {};
  const r = run({ 'constructor.cpp': [
    'struct Reader {',
    '  SDK::UCrHealth* target;',
    '  Reader(SDK::UCrHealth* h);',
    '};',
    'Reader::Reader(SDK::UCrHealth* h) : target(h) {',
    '  auto* o = target->Owner;',
    '}',
  ].join('\n') }, { operationStats });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
  assert.equal(operationStats.qualifiedMethodHeaders, 1);
  assert.ok(operationStats.ownerAssignments > 0);
});

test('braced-init constructor keeps owner context after other code', () => {
  const r = run({ 'constructor.cpp': [
    'void Unrelated() {}',
    'struct Reader {',
    '  SDK::UCrHealth* target;',
    '  Reader(SDK::UCrHealth* h);',
    '};',
    'Reader::Reader(SDK::UCrHealth* h) : target{h} {',
    '  auto* o = target->Owner;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
});

test('braced-init constructor defined inside a class body keeps owner context', () => {
  const r = run({ 'constructor.cpp': [
    'struct Reader {',
    '  SDK::UCrHealth* target;',
    '  Reader(SDK::UCrHealth* h) : target{h} {',
    '    auto* o = target->Owner;',
    '  }',
    '};',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
});

test('flags a direct member read through a typed pointer', () => {
  const r = run({ 'a.cpp': 'void f(SDK::UCrHealth* h) { float x = h->CurrentHealth; }\n' });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::CurrentHealth');
  assert.equal(r.findings[0].line, 1);
});

test('does not flag an engine class member', () => {
  const r = run({ 'a.cpp': 'void f(SDK::UEngineThing* e) { float x = e->MaxWalkSpeed; }\n' });
  assert.deepEqual(r.findings, []);
});

test('qualified SDK member type queries pass while evaluated game member reads remain caught', () => {
  const r = run({ 'a.cpp': [
    'using HealthType = decltype(SDK::UCrHealth::CurrentHealth);',
    'void f(SDK::UCrHealth* h) { float x = h->CurrentHealth; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].line, 2);
});

test('decltype queries through typed and inferred receivers pass without hiding evaluated reads', () => {
  const r = run({ 'a.cpp': [
    'void typed(SDK::UCrHealth* h) { using T = decltype(h->CurrentHealth); }',
    'void inferred(void* raw) {',
    '  auto* h = static_cast<SDK::UCrHealth*>(raw);',
    '  using T = decltype(h->CurrentHealth);',
    '  float value = h->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].line, 5);
});

test('nested multiline decltype queries are ignored and adjacent evaluated access is caught', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '  using T = decltype(',
    '    ((h)->CurrentHealth)',
    '  );',
    '  float value = h->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].line, 5);
});

test('decltype mapped-access macro definitions pass while compiled member-read macros remain caught', () => {
  const query = run({ 'a.cpp': '#define HEALTH_TYPE(object) decltype((object)->CurrentHealth)\n' });
  assert.deepEqual(query.findings, []);
  const read = run({ 'a.cpp': '#define RAW_HEALTH(object) ((object)->CurrentHealth)\n' });
  assert.deepEqual(kinds(read), ['suspect']);
});

test('sizeof and alignof of decltype game member types retain compiled-layout findings', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '  size_t size = sizeof(decltype(h->Held));',
    '  size_t alignment = alignof(decltype(SDK::UCrHealth::Held));',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['sizeof', 'sizeof']);
  assert.deepEqual(r.findings.map((x) => x.what), ['sizeof(FCrItem)', 'alignof(FCrItem)']);
});

test('decltype size queries preserve primitive, engine and SR_SIZE_CHECK behavior', () => {
  const noFinding = run({ 'a.cpp': [
    'void f(SDK::UEngineThing* e) {',
    '  size_t size = sizeof(decltype(e->MaxWalkSpeed));',
    '  size_t alignment = alignof(decltype(SDK::UEngineThing::MaxWalkSpeed));',
    '  size_t engine = sizeof(SDK::UEngineThing);',
    '  size_t primitive = sizeof(float);',
    '}',
  ].join('\n') });
  assert.deepEqual(noFinding.findings, []);
  const covered = run({ 'a.cpp': [
    'SR_SIZE_CHECK(FCrItem);',
    'void f(SDK::UCrHealth* h) { size_t size = sizeof(decltype(h->Held)); }',
  ].join('\n') });
  assert.deepEqual(covered.findings, []);
  assert.equal(covered.sizeChecked, 1);
});

test('decltype does not suppress offsetof or unrelated compiled offset diagnostics', () => {
  const r = run({ 'a.cpp': [
    'size_t member = offsetof(SDK::UCrHealth, CurrentHealth);',
    'void f(void* p) { using AddressType = decltype(reinterpret_cast<uint8_t*>(p) + 0x38); }',
  ].join('\n') });
  assert.deepEqual(kinds(r).sort(), ['offset', 'sizeof']);
});

test('follows auto, casts and method return types', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UObject* o) {',
    '  auto* h = static_cast<SDK::UCrHealth*>(o);',
    '  auto* s = h->GetSelf();',
    '  s->CurrentHealth = 1.0f;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].line, 4);
});

test('flags a suspect member on a receiver it cannot type', () => {
  const r = run({ 'a.cpp': 'void f() { auto* x = Unknown(); x->bGameOnlyFlag = true; }\n' });
  // bGameOnlyFlag also exists on an engine class, so it is not a suspect name
  assert.deepEqual(r.findings, []);
  const r2 = run({ 'a.cpp': 'void f() { auto* x = Unknown(); x->CurrentHealth = 1; }\n' });
  assert.deepEqual(kinds(r2), ['suspect']);
});

test('a member of the plugin\'s own struct is not a game member', () => {
  const r = run({ 'a.cpp': [
    'struct Entry { float CurrentHealth; };',
    'void f(Entry& e) { e.CurrentHealth = 2.0f; }',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('explicit shared and unique pointers distinguish local records from game objects', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'void f(std::shared_ptr<LocalRecord> shared, std::unique_ptr<LocalRecord>& unique, SDK::UCrHealth* game) {',
    '  float a = shared->CurrentHealth;',
    '  float b = unique->CurrentHealth;',
    '  float c = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.match(r.findings[0].what, /UCrHealth::CurrentHealth/);
});

test('auto preserves pointee types from standard smart-pointer factories', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'void f(SDK::UCrHealth* game) {',
    '  auto shared = std::make_shared<LocalRecord>();',
    '  auto unique = std::make_unique<LocalRecord>();',
    '  float a = shared->CurrentHealth;',
    '  float b = unique->CurrentHealth;',
    '  float c = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('shared-pointer aliases and alias chains retain local and game pointee distinctions', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'using FirstRecordPtr = std::shared_ptr<LocalRecord>;',
    'using RecordPtr = FirstRecordPtr;',
    'using GamePtr = std::shared_ptr<SDK::UCrHealth>;',
    'void f(RecordPtr local, GamePtr game) {',
    '  float a = local->CurrentHealth;',
    '  float b = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('typedef smart-pointer aliases and get/dereference preserve pointee types', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'typedef std::unique_ptr<LocalRecord> FirstRecordPtr;',
    'typedef FirstRecordPtr RecordPtr;',
    'void f(RecordPtr local, SDK::UCrHealth* game) {',
    '  float a = local.get()->CurrentHealth;',
    '  float b = (*local).CurrentHealth;',
    '  float c = local.operator->()->CurrentHealth;',
    '  float d = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('optional value wrappers preserve plugin-owned and game-specific receiver types', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'void f(std::optional<LocalRecord> local, std::optional<SDK::UCrHealth*> game) {',
    '  float a = local->CurrentHealth;',
    '  float b = game.value()->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.match(r.findings[0].what, /UCrHealth::CurrentHealth/);
});

test('functions returning smart pointers and standard containers preserve result types', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'std::shared_ptr<LocalRecord> GetLocalRecord();',
    'std::unordered_map<int, LocalRecord> GetLocalRecords();',
    'void f(SDK::UCrHealth* game) {',
    '  auto local = GetLocalRecord();',
    '  auto found = GetLocalRecords().find(1);',
    '  float a = local->CurrentHealth;',
    '  float b = found->second.CurrentHealth;',
    '  float c = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('namespace-qualified functions and optional method returns preserve nested local receiver types', () => {
  const r = run({ 'a.cpp': [
    'struct LocalSelection { int Revision; };',
    'struct LocalService { std::optional<LocalSelection> GetSelection() const; };',
    'struct LocalOwner { LocalService& service; std::optional<LocalSelection> selection; void Read(SDK::UCrHealth* game); };',
    'namespace LocalConfig { LocalSelection GetSelection(); }',
    'void LocalOwner::Read(SDK::UCrHealth* game) {',
    '  auto fromMethod = service.GetSelection();',
    '  auto fromNamespace = LocalConfig::GetSelection();',
    '  int a = fromMethod->Revision;',
    '  int b = selection->Revision;',
    '  int c = fromNamespace.Revision;',
    '  int d = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.match(r.findings[0].what, /UCrHealth::CurrentHealth/);
});

test('map and unordered-map iterator values distinguish local mapped records from game objects', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'using RecordMap = std::unordered_map<int, LocalRecord>;',
    'void f(RecordMap& records, std::map<int, LocalRecord>& ordered, SDK::UCrHealth* game) {',
    '  auto found = records.find(1);',
    '  auto first = ordered.begin();',
    '  std::map<int, LocalRecord>::iterator explicitIterator = ordered.begin();',
    '  float a = found->second.CurrentHealth;',
    '  float b = (*first).second.CurrentHealth;',
    '  float c = explicitIterator->second.CurrentHealth;',
    '  float d = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('standard sequence and associative container aliases infer range elements', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'using RecordList = std::vector<LocalRecord>;',
    'using RecordMap = std::map<int, LocalRecord>;',
    'void f(RecordList& records, RecordMap& mapped, SDK::UCrHealth* game) {',
    '  for (const auto& record : records) { float a = record.CurrentHealth; }',
    '  for (const auto& pair : mapped) { float b = pair.second.CurrentHealth; }',
    '  float c = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('standard iterator algorithms infer generic lambda parameters and returned iterators', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'using RecordSpan = std::span<LocalRecord>;',
    'void f(RecordSpan records, SDK::UCrHealth* game) {',
    '  auto found = std::ranges::find_if(records, [](const auto& candidate) { return candidate.CurrentHealth > 0.0f; });',
    '  float local = found->CurrentHealth;',
    '  float compiled = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('standard array static members and out-of-class plugin receiver fields stay typed', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'struct LocalCatalog { static constexpr std::array<LocalRecord, 1> Items{}; };',
    'struct LocalOwner { std::shared_ptr<LocalRecord> Value; void Check(SDK::UCrHealth* game); };',
    'void LocalOwner::Check(SDK::UCrHealth* game) {',
    '  float a = LocalCatalog::Items[0].CurrentHealth;',
    '  float b = Value->CurrentHealth;',
    '  float c = this->Value->CurrentHealth;',
    '  float d = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('nested local receiver chains and same-named SDK members remain distinguishable', () => {
  const r = run({ 'a.cpp': [
    'struct LocalInner { float CurrentHealth; };',
    'struct LocalOuter { std::shared_ptr<LocalInner> Nested; };',
    'void f(SDK::UCrHealth* game) {',
    '  auto local = std::make_shared<LocalOuter>();',
    '  float a = local->Nested->CurrentHealth;',
    '  float b = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.match(r.findings[0].what, /UCrHealth::CurrentHealth/);
});

test('a scoped alias shadows its outer alias without treating the game type as local', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { float CurrentHealth; };',
    'using SelectedPtr = std::shared_ptr<LocalRecord>;',
    'void f(SDK::UCrHealth* game) {',
    '  SelectedPtr local;',
    '  float a = local->CurrentHealth;',
    '  {',
    '    using SelectedPtr = SDK::UCrHealth*;',
    '    SelectedPtr shadow = game;',
    '    float b = shadow->CurrentHealth;',
    '  }',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('conflicting and unresolved receiver types remain suspect instead of being treated as local', () => {
  const r = run({
    'a.cpp': 'SDK::UCrHealth* disputed;\n',
    'b.cpp': 'LocalRecord* disputed;\nUnknownRecord* unresolved;\n',
    'c.cpp': [
      'struct LocalRecord { float CurrentHealth; };',
      'void f() { float a = disputed->CurrentHealth; float b = unresolved->CurrentHealth; }',
    ].join('\n'),
  });
  assert.deepEqual(kinds(r), ['suspect', 'suspect']);
});

test('colliding plugin types and unknown qualified receivers remain unresolved', () => {
  const r = run({ 'a.cpp': [
    'namespace First { struct Collision { int CurrentHealth; }; }',
    'namespace Second { struct Collision { float PluginValue; }; }',
    'struct LocalRecord { int CurrentHealth; };',
    'void f(LocalRecord local, Unknown::Collision* unresolved, Unknown::LocalRecord* unresolvedSameName, SDK::UCrHealth* game) {',
    '  int localValue = local.CurrentHealth;',
    '  int unknownValue = unresolved->CurrentHealth;',
    '  int sameNameValue = unresolvedSameName->CurrentHealth;',
    '  float gameValue = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect', 'suspect', 'member']);
});

test('colliding same-named plugin methods stay ambiguous instead of merging return types', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { int CurrentHealth; };',
    'namespace First { struct Factory { std::shared_ptr<LocalRecord> Get(); }; }',
    'namespace Second { struct Factory { std::shared_ptr<SDK::UCrHealth> Get(); }; }',
    'void f(Factory factory) {',
    '  auto result = factory.Get();',
    '  int value = result->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect']);
});

test('out-of-class methods resolve their nested receiver type despite a same-named peer type', () => {
  const r = run({ 'a.cpp': [
    'struct FirstOwner { struct Target { SDK::UCrHealth* Staged; }; void Read(Target& target); };',
    'struct SecondOwner { struct Target { int PluginValue; }; };',
    'void FirstOwner::Read(Target& target) { float value = target.Staged->CurrentHealth; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('namespace-qualified nested plugin types retain their local members', () => {
  const r = run({ 'a.cpp': [
    'namespace First::Second { class LocalService { public: struct Selection { int Revision; }; }; }',
    'struct LocalOwner { std::optional<First::Second::LocalService::Selection> selection; void Read(SDK::UCrHealth* game); };',
    'void LocalOwner::Read(SDK::UCrHealth* game) {',
    '  int local = selection->Revision;',
    '  float compiled = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('namespace aliases to nested plugin types retain their receiver members', () => {
  const r = run({
    'facts.h': [
      'namespace Records {',
      '  struct Facts { struct Spline { int PayloadData; }; };',
      '}',
    ].join('\n'),
    'reader.cpp': [
      'namespace Records {',
      '  using Alias = Facts;',
      '  void Read(Alias::Spline& spline, SDK::UCrHealth* game) {',
      '    int local = spline.PayloadData;',
      '    float compiled = game->CurrentHealth;',
      '  }',
      '}',
    ].join('\n'),
  });
  assert.deepEqual(kinds(r), ['member']);
});

test('qualified aliases preserve their namespace-qualified local target outside namespace scope', () => {
  const r = run({ 'a.cpp': [
    'namespace Records { struct Facts { struct Spline { int PayloadData; }; }; using Alias = Facts; }',
    'void Read(Records::Alias::Spline& spline, SDK::UCrHealth* game) {',
    '  int local = spline.PayloadData;',
    '  float compiled = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('namespace aliases resolve local type receivers without weakening game-member detection', () => {
  const r = run({ 'a.cpp': [
    'namespace Records { struct LocalRecord { int Revision; }; }',
    'namespace R = Records;',
    'void Read(R::LocalRecord& local, SDK::UCrHealth* game) {',
    '  int localRevision = local.Revision;',
    '  float compiled = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('comma-declared local members are recorded without masking the same SDK member', () => {
  const r = run({ 'a.cpp': [
    'struct LocalStamp { std::uint64_t Request = 0, Revision = 0; };',
    'void Read(LocalStamp& local, SDK::UCrHealth* game) {',
    '  auto revision = local.Revision;',
    '  float compiled = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('nested service selections retain local member types through optional and return wrappers', () => {
  const r = run({ 'types.h': [
    'namespace Services::Map::Terrain {',
    '  class TerrainService { public: struct Selection { int Revision; }; std::optional<Selection> GetSelection(); };',
    '}',
  ].join('\n'), 'reader.cpp': [
    'namespace Presentation {',
    '  class Owner {',
    '    Services::Map::Terrain::TerrainService& service_;',
    '    std::optional<Services::Map::Terrain::TerrainService::Selection> selection_;',
    '    void Read(SDK::UCrHealth* game) {',
    '      const auto selected = service_.GetSelection();',
    '      if (selected) { int value = selected->Revision; }',
    '      int cached = selection_->Revision;',
    '      float compiled = game->CurrentHealth;',
    '    }',
    '  };',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('out-of-class methods infer nested service selection members and keep game reads caught', () => {
  const r = run({ 'types.h': [
    'namespace Services::Map::Terrain {',
    '  class TerrainService { public: struct Selection { int Revision; }; std::optional<Selection> GetSelection(); };',
    '}',
  ].join('\n'), 'owner.h': [
    'namespace Presentation {',
    '  class Owner {',
    '    Services::Map::Terrain::TerrainService& service_;',
    '    std::optional<Services::Map::Terrain::TerrainService::Selection> selection_;',
    '    class Diagnostics;',
    '  public: void Read(SDK::UCrHealth* game);',
    '  };',
    '}',
    'namespace Peer { struct Owner { int CurrentHealth; }; }',
  ].join('\n'), 'owner.cpp': [
    'namespace Presentation {',
    'using TerrainService = Services::Map::Terrain::TerrainService;',
    'class Owner::Diagnostics { int localValue; };',
    'void Owner::Read(SDK::UCrHealth* game) {',
    '  const auto selected = service_.GetSelection();',
    '  if (selected) { int value = selected->Revision; }',
    '  int cached = selection_->Revision;',
    '  float compiled = game->CurrentHealth; int compiledRevision = game->Revision;',
    '}',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member', 'member']);
});

test('standard pointer-element containers do not report pointee game layout', () => {
  const r = run({ 'a.cpp': [
    'void f(std::vector<SDK::FCrItem*> raw, std::vector<std::shared_ptr<SDK::FCrItem>> shared, SDK::TArray<SDK::FCrItem*> engine) {',
    '  auto* a = raw.data(); auto* b = shared.data(); auto* c = engine.GetData();',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('standard by-value game containers remain strides despite a live-size ElementAt site', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'void f(std::vector<SDK::FCrItem>& items) { PluginMap::ElementAt(items, 0, Item_Size); }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['stride']);
  assert.equal(r.findings[0].what, 'vector<FCrItem>');
});

test('a live TArray step does not exempt a nested standard by-value container layout', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'void f(TArray<std::vector<SDK::FCrItem>>& items) { PluginMap::ElementAt(items, 0, Item_Size); }',
  ].join('\n') });
  assert.ok(kinds(r).includes('stride'));
  assert.ok(r.findings.some((finding) => finding.what === 'vector<FCrItem>'));
});

test('qualified free functions do not borrow an unrelated namespace return type', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { int CurrentHealth; };',
    'namespace Present { std::shared_ptr<LocalRecord> Fetch(); }',
    'void f(SDK::UCrHealth* game) {',
    '  auto local = Present::Fetch();',
    '  auto unresolved = Missing::Fetch();',
    '  int a = local->CurrentHealth;',
    '  int b = unresolved->CurrentHealth;',
    '  float c = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect', 'member']);
});

test('iterator algorithms infer only lambda parameters whose contracts are known', () => {
  const r = run({ 'a.cpp': [
    'struct LocalRecord { int CurrentHealth; };',
    'void f(std::vector<LocalRecord>& records, SDK::UCrHealth& key) {',
    '  auto found = std::lower_bound(records.begin(), records.end(), key, [](const auto& value, const auto& candidate) {',
    '    return value.CurrentHealth < candidate.CurrentHealth;',
    '  });',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect']);
});

test('improved receiver inference preserves game reads inside evaluated and decltype size contexts', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* game) {',
    '  using Query = decltype(game->Held);',
    '  size_t size = sizeof(decltype(game->Held));',
    '  size_t alignment = alignof(decltype(game->Held));',
    '  float evaluated = game->CurrentHealth;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['sizeof', 'sizeof', 'member']);
});

test('flags sizeof, stride and by-value of a game struct', () => {
  const r = run({ 'a.cpp': [
    'size_t n = sizeof(SDK::FCrItem);',
    'std::vector<int> v; SDK::TArray<SDK::FCrItem> arr;',
    'void g() { SDK::FCrItem local; }',
  ].join('\n') });
  assert.deepEqual(kinds(r).sort(), ['byvalue', 'sizeof', 'stride']);
});

test('SR_SIZE_CHECK of the struct suppresses sizeof, stride and by-value', () => {
  const r = run({ 'a.cpp': [
    'SR_SIZE_CHECK(FCrItem)',
    'size_t n = sizeof(SDK::FCrItem);',
    'SDK::TArray<SDK::FCrItem> arr;',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
  assert.equal(r.sizeChecked, 2);
});

test('flags compiled offsets and named offset constants, not float constants', () => {
  const r = run({ 'a.cpp': [
    'void f(void* p) { auto v = *reinterpret_cast<int*>(reinterpret_cast<uint8_t*>(p) + 0x38); }',
    'constexpr int kThingOffset = 0x2998;',
    'constexpr float kFloorOffset = 200.0;',
  ].join('\n') });
  assert.deepEqual(kinds(r).sort(), ['offset', 'offset']);
});

test('large hexadecimal casts to pointers and wide integers are reported while 32-bit uses pass', () => {
  const r = run({ 'a.cpp': [
    'uint32_t a = static_cast<uint32_t>(0x12345678);',
    'int32_t small = static_cast<int32_t>(0x12345678);',
    'FGuid guid(0x12345678, 0x23456789, 0x34567890, 0x45678901);',
    'auto* b = reinterpret_cast<void*>(0x12345678);',
    'auto c = static_cast<uintptr_t>(0x12345678);',
    'auto d = (std::intptr_t)0x12345678;',
    'auto e = UINT_PTR(0x12345678);',
    'auto* f = (void*)0x12345678;',
    'auto* cStyle = (uint8_t*)(0x140001000);',
    'auto g = static_cast<uint64_t>(0x140001000);',
    'auto h = static_cast<size_t>(0x140001000);',
    'auto j = static_cast<int64_t>(0x140001000);',
    'auto k = static_cast<DWORD64>(0x140001000);',
    'auto fn = reinterpret_cast<Fn>(0x140001000);',
    'auto* q = std::bit_cast<void*>(0x140001000);',
    'auto bits = std::bit_cast<uint64_t>(0x140001000);',
    'auto wideBits = std::bit_cast<unsigned long long>(0x140001000);',
    'auto wide = static_cast<unsigned long long>(0x140001000);',
  ].join('\n') });
  assert.deepEqual(kinds(r), Array(15).fill('offset'));
  assert.deepEqual(r.findings.map((x) => x.line), [4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18]);
});

test('large hexadecimal inside a call argument of a cast is not a cast operand', () => {
  const r = run({ 'a.cpp': [
    'auto* a = reinterpret_cast<void*>(Compute(0x12345678));',
    'auto b = static_cast<uint64_t>(Hash(0xDEADBEEF));',
    'auto* c = reinterpret_cast<void*>(0x12345678);',
    'auto d = static_cast<uint64_t>(0xDEADBEEF);',
    'auto e = (std::intptr_t)0x12345678;',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['offset', 'offset', 'offset']);
  assert.deepEqual(r.findings.map((x) => x.line), [3, 4, 5]);
});

test('decltype compiled layouts remain reported in nested, by-value and container contexts', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '  auto n = sizeof(std::remove_reference_t<decltype(h->CurrentHealth)>);',
    '  decltype(h->CurrentHealth) copy{};',
    '  TArray<decltype(h->CurrentHealth)> values;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r).sort(), ['byvalue', 'sizeof', 'stride']);
});

test('receiver inference preserves game type through class methods and fallback member names', () => {
  const r = run({ 'a.cpp': [
    'struct Service { SDK::UCrHealth* Find(); };',
    'struct Reader { Service service; void Read() { auto* h = service.Find(); auto* o = h->Owner; } };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
});

test('receiver inference includes plugin base fields', () => {
  const r = run({ 'a.cpp': [
    'struct Base { SDK::UCrHealth* target; };',
    'struct Derived : Base { void Read() { auto* o = target->Owner; } };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('receiver inference survives constructor initializer lists', () => {
  const r = run({ 'a.cpp': [
    'struct Reader { SDK::UCrHealth* target; Reader(SDK::UCrHealth* h) : target(h) { auto* o = target->Owner; } };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('decorated templated classes and unions retain member receiver types', () => {
  const r = run({ 'a.cpp': [
    'template<class T> struct alignas(8) API Decorated { SDK::UCrHealth* value; };',
    'union Values { SDK::UCrHealth* value; };',
    'void f(Decorated<int> d, Values v) { auto* first = d.value; auto* second = v.value; auto* o = second->Owner; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
});

test('receiver inference handles trailing return types and using namespace', () => {
  const r = run({ 'a.cpp': [
    'using namespace SDK;',
    'struct Reader { auto Find() -> UCrHealth*; };',
    'void f(Reader r) { auto* h = r.Find(); auto* o = h->Owner; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member'], JSON.stringify({ findings: r.findings, unresolved: r.unresolved }));
});

test('enclosing class method calls keep their receiver owner through nested scopes', () => {
  const r = run({ 'a.cpp': [
    'namespace Outer::Inner {',
    'struct Reader { SDK::UCrHealth* Find(); void Read() {',
    '  auto* h = Find(); { auto lambda = [this] { auto* h2 = Find(); return h2; }; }',
    '  auto* o = h->Owner;',
    '} };',
    'SDK::UCrHealth* Reader::Find() { return nullptr; }',
    'struct Other { std::string* Find(); void Read() { auto* local = Find(); auto* o = local->Owner; } };',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
});

test('unresolved local trailing return methods do not throw or acquire unrelated method types', () => {
  const r = run({ 'a.cpp': [
    'struct Reader { auto F() -> std::string; void Read() { auto* value = F(); auto* o = value->Owner; } };',
    'struct Other { SDK::UCrHealth* F(); };',
  ].join('\n') });
  assert.deepEqual(kinds(r), []);
});

test('ordinary member access cannot overwrite a method trailing return type', () => {
  const r = run({ 'a.cpp': [
    'struct Reader { auto Find() -> SDK::UCrHealth*; void Read() { auto* h = Find(); auto* unrelated = h->CurrentHealth; auto* again = Find(); auto* o = again->Owner; } };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member', 'member']);
  assert.deepEqual(r.findings.map((f) => f.what), ['UCrHealth::CurrentHealth', 'UCrHealth::Owner']);
});

test('a method call result used directly with -> keeps its trailing return type', () => {
  const r = run({ 'a.cpp': [
    'struct Reader { auto Find() -> SDK::UCrHealth*; void Read() { auto* o = Find()->Owner; auto* again = Find(); auto* p = again->CurrentHealth; } };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member', 'member']);
  assert.deepEqual(r.findings.map((f) => f.what), ['UCrHealth::Owner', 'UCrHealth::CurrentHealth']);
});

test('TArray analysis keeps accepted live-step behavior with repeated identifiers', () => {
  const r = run({ 'a.cpp': [
    'void f(int i) {',
    '  SDK::TArray<SDK::FCrItem> items; PluginMap::ElementAt(items, 0, Item_Size);',
    '  { SDK::TArray<SDK::FCrItem> items; auto& element = items[i]; }',
    '  SDK::TArray<SDK::FCrItem> untouched;',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((f) => f.line), [2, 3, 4]);
});

test('receiver inference restores the outer type after a shadowed local variable scope', () => {
  const r = run({ 'a.cpp': [
    'struct Reader { SDK::UCrHealth* Find(); void Read() {',
    '  auto* h = Find(); { std::string* h = nullptr; auto* ignored = h->size(); }',
    '  auto* o = h->Owner;',
    '} };',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::Owner');
});

test('nested aliased plugin records keep members distinct from same-named game fields', () => {
  const r = run({ 'a.cpp': [
    'namespace MiniMap::BuildingAcquisition {',
    '  struct BuildingAcquiredFacts { struct Spline { std::optional<int> PayloadData; }; };',
    '  using Facts = BuildingAcquiredFacts;',
    '  struct Reader { void Read(const Facts::Spline& nativeSpline); };',
    '  void Reader::Read(const Facts::Spline& nativeSpline) { if (nativeSpline.PayloadData) {} }',
    '}',
    'void unknown(void* value) { auto* payload = value->PayloadData; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect']);
  assert.equal(r.findings[0].line, 7);
});

test('same-named plugin classes in separate files and namespaces keep distinct identities', () => {
  const r = run({
    'a.cpp': 'namespace A { struct Node { SDK::UCrHealth* value; }; }\n',
    'b.cpp': 'namespace B { struct Node { SDK::UCrHealth* value; void Read() { auto* o = value->Owner; } }; }\n',
  });
  assert.deepEqual(kinds(r), ['member'], JSON.stringify({ findings: r.findings, unresolved: r.unresolved }));
});

test('SDK aliases preserve global SDK identity across source files', () => {
  const r = run({
    'a.cpp': 'using UCrHealth = SDK::UCrHealth;\n',
    'b.cpp': 'void f(UCrHealth* h) { auto* o = h->Owner; }\n',
  });
  assert.deepEqual(kinds(r), ['member']);
});

test('engine bitfields are excluded while relevant game-only bitfields and interface fields stay distinguishable', () => {
  const r = run({ 'a.cpp': [
    'struct Hooks { void* Images; }; struct Style { bool bPersistent; };',
    'void f(SDK::UEngineThing* character, Hooks* hooks, Style style, void* unknown) {',
    '  bool a = character->bIsCrouched;',
    '  auto* b = hooks->Images;',
    '  bool c = style.bPersistent;',
    '  bool d = unknown->bGameOnlyBitfield;',
    '  auto* e = unknown->Images;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect', 'suspect']);
  assert.deepEqual(r.findings.map((f) => f.member), ['bGameOnlyBitfield', 'Images']);
  assert.deepEqual(r.findings.map((f) => f.line), [6, 7]);
});

test('zero scan adjustment defaults are ignored while nonzero compiled offsets remain reported', () => {
  const r = run({ 'a.cpp': [
    'constexpr int32_t kScanOffset = 0;',
    'constexpr int32_t kFieldOffset = 0x38;',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['offset']);
  assert.deepEqual(r.findings.map((x) => x.line), [2]);
});

test('compiled private game-field candidate offsets remain reported', () => {
  const r = run({ 'a.cpp': 'constexpr int32_t kCurrentHealthOffset = 0x40;\n' });
  assert.deepEqual(kinds(r), ['offset']);
});

test('NetCore compiled members are engine members while game-specific compiled members remain reported', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UNetCoreThing* n) { int x = n->NetCoreValue; }',
    'void g(SDK::UCrHealth* h) { float x = h->CurrentHealth; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['member']);
  assert.equal(r.findings[0].what, 'UCrHealth::CurrentHealth');
});

test('the official engine package configuration includes NetCore', () => {
  const allow = loadAllow(new URL('./rule3-allow.json', import.meta.url));
  assert.equal(allow.enginePackages.has('NetCore'), true);
});

test('flags a plugin struct laid over game memory', () => {
  const r = run({ 'a.cpp': [
    'struct HealthView { float a; float b; };',
    'void f(void* p) { auto* v = reinterpret_cast<HealthView*>(p); }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['overlay']);
});

test('an exception with a reason removes the finding; a stale one is reported', () => {
  const allow = { ...ALLOW, exceptions: [
    { plugin: 'Fake', file: 'a.cpp', kind: 'offset', what: 'kThingOffset', reason: 'engine layout' },
    { plugin: 'Fake', file: 'gone.cpp', reason: 'was needed once' },
  ] };
  const r = run({ 'a.cpp': 'constexpr int kThingOffset = 0x2998;\n' }, { allow });
  assert.deepEqual(r.findings, []);
  assert.equal(r.allowed.length, 1);
  assert.equal(r.stale.length, 1);
});

test('an exception without a reason is refused', () => {
  const allow = { ...ALLOW, exceptions: [{ plugin: 'Fake', file: 'a.cpp' }] };
  assert.throws(() => run({ 'a.cpp': 'int x;\n' }, { allow }), /no reason/);
});

test('applyAllow matches file by path suffix and plugin', () => {
  const allow = { exceptions: [{ plugin: 'Other', file: 'a.cpp', reason: 'r' }, { plugin: 'Fake', file: 'a.cpp', reason: 'r' }] };
  const f = { file: 'sub/a.cpp', kind: 'member', what: 'X::y' };
  assert.equal(applyAllow([f], allow, 'Fake').allowed.length, 1);
  assert.equal(applyAllow([f], { exceptions: [allow.exceptions[0]] }, 'Fake').kept.length, 1);
});

test('an allow entry matches from any checkout path (repo-relative)', () => {
  const f = fixture({});
  try {
    // two checkouts of one repo at different depths, each with a .git entry
    for (const dir of ['checkout', join('wt', 'deep', 'checkout')]) {
      const repo = join(f.root, dir);
      mkdirSync(join(repo, 'src'), { recursive: true });
      writeFileSync(join(repo, '.git'), 'gitdir: elsewhere');
      writeFileSync(join(repo, 'src', 'a.cpp'), 'constexpr int kThingOffset = 0x2998;');
      writeFileSync(f.allowFile, JSON.stringify({ ...ALLOW, exceptions: [{ plugin: 'Fake', file: 'src/a.cpp', kind: 'offset', what: 'kThingOffset', reason: 'engine layout' }] }));
      for (const source of [repo, join(repo, 'src')]) {
        const r = check({ plugin: 'Fake', sdkDir: f.sdk, sources: [source], allowFile: f.allowFile, mode: 'report' });
        assert.deepEqual(r.findings, [], source);
        assert.equal(r.allowed.length, 1, source);
        assert.equal(r.allowed[0].file, 'src/a.cpp');
      }
    }
  } finally { f.done(); }
});

test('an alignof allow entry carries kind, what and a reason, and matches only its file', () => {
  const entry = { plugin: 'Fake', file: 'a.cpp', kind: 'sizeof', what: 'alignof(FCrItem)', reason: 'alignment input; fails closed' };
  const allow = { ...ALLOW, exceptions: [entry] };
  const body = 'size_t x = alignof(SDK::FCrItem);';
  const ok = run({ 'a.cpp': body }, { allow });
  assert.deepEqual(ok.findings, []);
  assert.equal(ok.allowed[0].reason, 'alignment input; fails closed');
  assert.equal(run({ 'b.cpp': body }, { allow }).findings.length, 1);
});

test('comments and strings are not scanned', () => {
  const r = run({ 'a.cpp': [
    '// h->CurrentHealth',
    '/* sizeof(SDK::FCrItem) */',
    'const char* s = "h->CurrentHealth + 0x38";',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
  assert.equal(stripNonCode('a // b\nc').includes('b'), false);
});

const devRead = (ind = '') => `${ind}float x = h->CurrentHealth;`;

test('a read inside PLUGIN_DEV_ROW_FALLBACK is skipped, a read outside is flagged', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#endif',
    '  float y = h->Revision;',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [5]);
  const d = run({ 'a.cpp': 'void f(SDK::UCrHealth* h) {\n#if defined(PLUGIN_DEV_ROW_FALLBACK)\n' + devRead() + '\n#endif\n}\n' });
  assert.deepEqual(d.findings, []);
});

test('the #else body of PLUGIN_DEV_ROW_FALLBACK is scanned, the #ifndef body too', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#else',
    devRead(),
    '#endif',
    '#ifndef PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#else',
    devRead(),
    '#endif',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [5, 8]);
});

test('other conditionals are untouched and nesting inside a skipped block balances', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    '#if 1',
    devRead(),
    '#else',
    devRead(),
    '#endif',
    '#ifdef OTHER',
    devRead(),
    '#endif',
    '#endif',
    '#ifdef OTHER',
    devRead(),
    '#endif',
    devRead(),
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [13, 15]);
});

test('blanking keeps every line and length', () => {
  const src = 'a\r\n#ifdef PLUGIN_DEV_ROW_FALLBACK\r\nb\r\n#endif\r\nc\n';
  const out = blankDevRowFallback(src);
  assert.equal(out.split('\n').length, src.split('\n').length);
  assert.equal(out.length, src.length);
  assert.equal(out.includes('b'), false);
  assert.ok(out.includes('c'));
});

test('#elif ends an ifdef block and keeps an ifndef body skipped', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#elif OTHER',
    devRead(),
    '#endif',
    '#ifndef PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#elif OTHER',
    devRead(),
    '#endif',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [5, 8]);
});

test('#if defined X without parentheses and spaced directives are recognised, CRLF with a trailing comment too', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#if defined PLUGIN_DEV_ROW_FALLBACK',
    devRead(),
    '#endif',
    '#  ifdef   PLUGIN_DEV_ROW_FALLBACK  // dev only\r',
    devRead(),
    '  #  endif // dev\r',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK // dev\r',
    devRead(),
    '#endif\r',
    devRead(),
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [11]);
});

test('a missing #endif fails the check and names the macro and line', () => {
  assert.throws(() => run({ 'a.cpp': 'void f() {}\n#ifdef PLUGIN_DEV_ROW_FALLBACK\nint x;\n' }),
    /a\.cpp:2: .*PLUGIN_DEV_ROW_FALLBACK.*no matching #endif/);
});

test('directives inside a block comment are ignored', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '/*',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    '*/',
    devRead(),
    '/* x',
    '#endif',
    '*/',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [5]);
});

test('#else and #elif of a nested conditional inside a skipped block do not end the skip', () => {
  const r = run({ 'a.cpp': [
    'void f(SDK::UCrHealth* h) {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    '#ifdef A',
    '#ifndef B',
    devRead(),
    '#elif C',
    devRead(),
    '#else',
    devRead(),
    '#endif',
    '#else',
    devRead(),
    '#endif',
    '#else',
    devRead(),
    '#endif',
    devRead(),
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.line), [15, 17]);
});

test('PLUGIN_MAP_MIGRATED turns auto mode into enforcement', () => {
  const body = 'void f(SDK::UCrHealth* h) { h->CurrentHealth = 0; }\n';
  const notMigrated = run({ 'a.cpp': body }, { mode: 'auto' });
  assert.equal(notMigrated.enforced, false);
  const migrated = run({ 'a.cpp': body, 'm.h': 'static const unsigned kFlags = PLUGIN_MAP_MIGRATED;\n' }, { mode: 'auto' });
  assert.equal(migrated.enforced, true);
  assert.equal(declaresMigrated(stripNonCode('kFlags = PLUGIN_MAP_MIGRATED;')), true);
  assert.equal(declaresMigrated(stripNonCode('// PLUGIN_MAP_MIGRATED')), false);
});

test('exit codes: findings fail under enforce, pass in report, bad usage is 2', () => {
  const f = fixture({ 'a.cpp': 'void f(SDK::UCrHealth* h) { h->CurrentHealth = 0; }\n' });
  const out = join(f.root, 'out.json');
  const base = ['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--allow', f.allowFile];
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = () => true;
  try {
    assert.equal(main([...base, '--mode', 'enforce', '--json', out]), EXIT_VIOLATION);
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).status, 'fail');
    assert.equal(main([...base, '--mode', 'report', '--json', out]), EXIT_OK);
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).status, 'findings');
    assert.equal(main([...base, '--mode', 'bogus']), EXIT_USAGE);
    assert.equal(main(['--plugin', 'Fake']), EXIT_USAGE);
  } finally {
    process.stdout.write = write;
    f.done();
  }
});

test('a clean plugin reports clean and passes under enforce', () => {
  const f = fixture({ 'a.cpp': 'int main() { return 0; }\n' });
  const out = join(f.root, 'out.json');
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = () => true;
  try {
    assert.equal(main(['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--allow', f.allowFile, '--mode', 'enforce', '--json', out]), EXIT_OK);
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).status, 'clean');
  } finally {
    process.stdout.write = write;
    f.done();
  }
});

test('a stride stepped by ElementAt with the SR_SIZE spec is covered', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'const uint8_t* f(SDK::TArray<SDK::FCrItem>& arr) { return PluginMap::ElementAt(arr, 1, Fields::Item_Size); }',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('a stride stepped by index * spec.resolvedSize is covered', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'const uint8_t* g(SDK::TArray<SDK::FCrItem>& arr, int i) {',
    '  return reinterpret_cast<const uint8_t*>(arr.GetData()) + i * Item_Size.resolvedSize;',
    '}',
    'size_t h(const uint8_t* data, int i) { return i * Item_Size.resolvedSize; }',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('a typed arr[i] next to an ElementAt in the same file is still a stride', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'const uint8_t* a(SDK::TArray<SDK::FCrItem>& live) { return PluginMap::ElementAt(live, 1, Item_Size); }',
    'int b(SDK::TArray<SDK::FCrItem>& arr, int i) { auto& x = arr[i]; return &x != nullptr; }',
    'void c(SDK::TArray<SDK::FCrItem>& more, int i) { PluginMap::ElementAt(more, 0, Item_Size); auto* p = more.GetData() + i; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['stride', 'stride']);
  assert.deepEqual(r.findings.map((x) => x.line), [3, 4]);
});

test('a TArray argument passed inline to ElementAt is not a stride', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'const uint8_t* f(void* raw) { return PluginMap::ElementAt(*static_cast<SDK::TArray<SDK::FCrItem>*>(raw), 2, Item_Size); }',
    'const uint8_t* g(const SDK::TArray<SDK::FCrItem>& arr) { return arr.Num() ? PluginMap::ElementAt(arr, 0, Item_Size) : nullptr; }',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('a TArray pointer that is null-tested, counted and stepped by ElementAt is not a stride', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'const uint8_t* f(SDK::TArray<SDK::FCrItem>* items) {',
    '  if (!items || items->Num() == 0) return nullptr;',
    '  return PluginMap::ElementAt(*items, 0, Item_Size);',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('aliasing, iterating or taking GetData() of a TArray stays a stride beside an ElementAt', () => {
  const r = run({ 'a.cpp': [
    'inline auto Item_Size = SR_SIZE(FCrItem);',
    'void a(SDK::TArray<SDK::FCrItem>& x) { PluginMap::ElementAt(x, 0, Item_Size); auto& y = x; }',
    'void b(SDK::TArray<SDK::FCrItem>& x) { PluginMap::ElementAt(x, 0, Item_Size); for (auto& e : x) {} }',
    'void c(SDK::TArray<SDK::FCrItem>& x) { PluginMap::ElementAt(x, 0, Item_Size); auto* p = x.GetData(); }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['stride', 'stride', 'stride']);
});

test('mentioning SR_SIZE does not excuse a sizeof or a stride in a file that never steps by it', () => {
  const r = run({
    'a.cpp': 'inline auto Item_Size = SR_SIZE(FCrItem);\nsize_t n = sizeof(SDK::FCrItem);\n',
    'b.cpp': 'void h(SDK::TArray<SDK::FCrItem>& arr) { auto n = arr.Num() * sizeof(SDK::FCrItem); }\n',
    'c.cpp': 'void k(SDK::TArray<SDK::FCrItem>& arr) { auto p = PluginMap::ElementAt(arr, 0, Other_Size); }\n',
  });
  assert.deepEqual(kinds(r).sort(), ['sizeof', 'sizeof', 'stride', 'stride']);
});

test('a self-referential namespace alias does not recurse forever', () => {
  const r = run({ 'a.cpp': [
    'void f() {',
    '  using Params = SDK::Params::Some_Function;',
    '  Params p{};',
    '}',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('a class that lists interface bases after its first base is indexed', () => {
  const r = run({ 'a.cpp': 'int f(SDK::UEngineMultiBase* mesh) { return mesh->SocketList; }\n' });
  assert.deepEqual(r.findings, []);
});

test('a member read on a class with several bases is reported for every base', () => {
  const r = run({ 'a.cpp': [
    'int f(SDK::UCrMultiBase* a) { return a->MultiValue + a->CurrentHealth + a->MixinRevision; }',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => x.member ?? x.name).sort(), ['CurrentHealth', 'MixinRevision', 'MultiValue']);
});

test('a member read on a single-base class is still reported', () => {
  const r = run({ 'a.cpp': [
    'int f(SDK::UCrHealth* a) { return a->CurrentHealth; }',
    'inline auto Item_Size = SR_SIZE(FCrItem);',
  ].join('\n') });
  assert.equal(r.findings.length, 1);
});

test('template arguments of a specialization are not declared plugin types', () => {
  const r = run({ 'a.cpp': [
    'template <typename T, typename U> struct Pair {};',
    'template <typename T> struct Pair<T, char> { T first; };',
    'const char* f(const void* p) { return reinterpret_cast<const char*>(p); }',
    'char* g(void* p) { return reinterpret_cast<char*>(p); }',
  ].join('\n') });
  assert.deepEqual(r.findings, []);
});

test('a specialization is still registered under its own name for the overlay check', () => {
  const r = run({ 'a.cpp': [
    'template <typename T> struct Layout {};',
    'template <> struct Layout<int> { int a; };',
    'Layout<int>* f(void* p) { return reinterpret_cast<Layout*>(p); }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['overlay']);
});

test('a member read on a type declared in the scanned sources is not a suspect', () => {
  const r = run({
    'types.h': 'struct IPluginHooks { void* Images; };\nstruct PluginDrawStyle { bool bPersistent; };\n',
    'a.cpp': [
      'void f(IPluginHooks* hooks, PluginDrawStyle style) {',
      '  auto* a = hooks->Images;',
      '  bool b = style.bPersistent;',
      '}',
    ].join('\n'),
  });
  assert.deepEqual(r.findings, []);
});

test('a member read on an undeclared type name stays suspect', () => {
  const r = run({ 'a.cpp': [
    'void f(IPluginHooks* hooks) {',
    '  auto* a = hooks->Images;',
    '}',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect']);
});

test('the same member name reports on a game receiver, a void pointer and an unfollowed auto', () => {
  const r = run({
    'types.h': 'struct IPluginHooks { void* Images; };\n',
    'a.cpp': [
      'void f(IPluginHooks* hooks, SDK::UCrHealth* game, void* raw) {',
      '  auto* a = hooks->Images;',
      '  float b = game->CurrentHealth;',
      '  float c = raw->CurrentHealth;',
      '  auto* d = Unknown();',
      '  float e = d->CurrentHealth;',
      '}',
    ].join('\n'),
  });
  assert.deepEqual(kinds(r), ['member', 'suspect', 'suspect']);
  assert.deepEqual(r.findings.map((f) => f.line), [3, 4, 6]);
});

test('a member read on a template parameter stays a suspect when no local type has that member', () => {
  const r = run({ 'a.h': [
    'template <typename T> float Read(T* p) { return p->CurrentHealth; }',
    'template <class T, typename... Rest> struct Holder {',
    '  T* ptr;',
    '  float Get() { return ptr->CurrentHealth; }',
    '  template <typename U> float Other(U& u) { return u.CurrentHealth; }',
    '};',
    'float Outside(Unknown* p) { return p->CurrentHealth; }',
  ].join('\n') });
  assert.deepEqual(kinds(r), ['suspect', 'suspect', 'suspect', 'suspect']);
  assert.deepEqual(r.findings.map((f) => f.line), [1, 4, 5, 7]);
});

test('a template parameter read is silent only when a plugin type declares that member', () => {
  const r = run({ 'a.h': [
    'struct Local { float CurrentHealth; };',
    'template <typename T> float Read(T* p) { return p->CurrentHealth; }',
    'float Outside(Unknown* p) { return p->CurrentHealth; }',
  ].join('\n') });
  assert.deepEqual(r.findings.map((f) => [f.kind, f.line]), [['suspect', 3]]);
});

test('a template parameter read is silent when a decls type declares that member', () => {
  const src = { 'a.h': 'template <typename T> float Read(T* p) { return p->CurrentHealth; }\n' };
  assert.deepEqual(runDecls(src, { 'h.h': 'struct Health { float CurrentHealth; };\n' }).json.findings, []);
  assert.deepEqual(runDecls(src, { 'h.h': 'struct Health { float Other; };\n' }).json.findings.map((f) => f.kind), ['suspect']);
});

test('a source root given directly is scanned even when its own name is a skipped directory name', () => {
  const root = mkdtempSync(join(tmpdir(), 'r3src-'));
  try {
    const inc = join(root, 'plugin-sdk', 'include');
    mkdirSync(join(inc, 'plugin-sdk'), { recursive: true });
    writeFileSync(join(inc, 'a.h'), 'struct A {};\n');
    writeFileSync(join(inc, 'plugin-sdk', 'b.h'), 'struct B {};\n');
    const files = listSources([join(root, 'plugin-sdk')]).map((p) => p.slice(root.length).replace(/\\/g, '/'));
    assert.deepEqual(files, ['/plugin-sdk/include/a.h']);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---- --decls: declaration-only roots --------------------------------------

function runDecls(files, declFiles, { parent = 'decls', mode = 'auto' } = {}) {
  const f = fixture(files);
  const dir = join(f.root, parent, 'include');
  mkdirSync(dir, { recursive: true });
  for (const [name, body] of Object.entries(declFiles)) writeFileSync(join(dir, name), body);
  const out = join(f.root, 'out.json');
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = () => true;
  try {
    const code = main(['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--decls', dir, '--allow', f.allowFile, '--mode', mode, '--json', out]);
    return { code, json: JSON.parse(readFileSync(out, 'utf8')) };
  } finally {
    process.stdout.write = write;
    f.done();
  }
}

const CLEAN_SRC = { 'a.cpp': 'void f() {}\n' };

test('a decls dir with an overlay and a game sizeof gives no finding and exit 0', () => {
  const r = runDecls({ ...CLEAN_SRC, 'm.cpp': '#define PLUGIN_MAP_MIGRATED 1\n' }, {
    'raw.h': [
      'struct RawArray { int a; };',
      'RawArray* f(void* p) { return reinterpret_cast<RawArray*>(p); }',
      'size_t n = sizeof(SDK::FCrItem);',
    ].join('\n'),
  }, { mode: 'enforce' });
  assert.equal(r.code, EXIT_OK);
  assert.deepEqual(r.json.findings, []);
});

test('a type declared only in a decls dir is a known receiver, a game receiver still reports', () => {
  const src = { 'a.cpp': [
    'void f(IPluginHooks* hooks, SDK::UCrHealth* game) {',
    '  auto* a = hooks->Images;',
    '  game->Images = nullptr;',
    '}',
  ].join('\n') };
  const withDecl = runDecls(src, { 'hooks.h': 'struct IPluginHooks { void* Images; };\n' });
  assert.deepEqual(withDecl.json.findings.map((x) => [x.kind, x.line]), [['member', 3]]);
  const without = runDecls(src, { 'other.h': 'struct Unrelated {};\n' });
  assert.deepEqual(without.json.findings.map((x) => [x.kind, x.line]), [['suspect', 2], ['member', 3]]);
});

test('a decls file naming the migrated macro does not make the plugin migrated', () => {
  const r = runDecls({ 'a.cpp': 'void f(SDK::UCrHealth* h) { h->CurrentHealth = 0; }\n' },
    { 'macros.h': 'enum Flags { PLUGIN_MAP_MIGRATED = 1 };\n' });
  assert.equal(r.json.migrated, false);
  assert.equal(r.json.enforced, false);
  assert.equal(r.json.findings.length, 1);
  assert.equal(r.code, EXIT_OK);
});

test('a decls root under a skipped directory name is still read', () => {
  const r = runDecls({ 'a.cpp': 'void f(IPluginHooks* h) { auto* a = h->Images; }\n' },
    { 'hooks.h': 'struct IPluginHooks { void* Images; };\n' }, { parent: 'plugin-sdk' });
  assert.deepEqual(r.json.findings, []);
});

test('an empty decls dir is not an error', () => {
  const f = fixture(CLEAN_SRC);
  const empty = join(f.root, 'empty');
  mkdirSync(empty);
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = () => true;
  try {
    assert.equal(main(['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--decls', empty, '--allow', f.allowFile]), EXIT_OK);
  } finally {
    process.stdout.write = write;
    f.done();
  }
});

test('a missing decls dir is a usage error like a missing source dir', () => {
  const f = fixture(CLEAN_SRC);
  const write = process.stderr.write.bind(process.stderr);
  process.stderr.write = () => true;
  try {
    assert.equal(main(['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--decls', join(f.root, 'nope'), '--allow', f.allowFile]), EXIT_USAGE);
  } finally {
    process.stderr.write = write;
    f.done();
  }
});

test('a decls type never replaces or ambiguates a plugin type of the same name', () => {
  const src = { 'a.cpp': [
    'struct Entry { SDK::UCrHealth* h; };',
    'void f(Entry& e) { e.h->CurrentHealth = 0; }',
  ].join('\n') };
  const r = runDecls(src, { 'e.h': 'namespace X { struct Entry {}; }\nstruct Entry { int other; };\n' });
  assert.deepEqual(r.json.findings.map((x) => [x.kind, x.line]), [['member', 2]]);
});

test('a decls type of the same name does not add members to a plugin type', () => {
  const src = { 'a.cpp': [
    'struct Entry { int mine; };',
    'void f(Entry& e, SDK::UCrHealth* g) { auto* a = e.CurrentHealth; }',
  ].join('\n') };
  const withDecl = runDecls(src, { 'e.h': 'struct Entry { float CurrentHealth; };\n' });
  const without = runDecls(src, { 'e.h': 'struct Other {};\n' });
  assert.deepEqual(without.json.findings.map((x) => [x.kind, x.line]), [['suspect', 2]]);
  assert.deepEqual(withDecl.json.findings.map((x) => [x.kind, x.line]), [['suspect', 2]]);
});

test('a cast to a decls-only struct in plugin code is not an overlay', () => {
  const src = { 'a.cpp': 'Vertex* f(char* p) { return reinterpret_cast<Vertex*>(p); }\n' };
  assert.deepEqual(runDecls(src, { 'v.h': 'struct Vertex { float x; };\n' }).json.findings, []);
  const own = runDecls({ 'a.cpp': 'struct Vertex { float x; };\n' + src['a.cpp'] }, { 'v.h': 'struct Vertex { float x; };\n' });
  assert.deepEqual(own.json.findings.map((x) => x.kind), ['overlay']);
});

test('a decls alias or size check never changes what a plugin declares', () => {
  const src = { 'a.cpp': [
    'using Handle = SDK::UCrHealth*;',
    'size_t n = sizeof(SDK::FCrItem);',
    'void f(Handle h) { h->CurrentHealth = 0; }',
  ].join('\n') };
  const r = runDecls(src, { 'h.h': 'using Handle = int;\n#define SR_SIZE_CHECK(Class)\nSR_SIZE_CHECK(FCrItem)\n' });
  assert.deepEqual(r.json.findings.map((x) => [x.kind, x.line]), [['sizeof', 2], ['member', 3]]);
});

test('a hard address in extra parentheses after a named cast is reported', () => {
  const r = run({ 'a.cpp': [
    'auto* a = reinterpret_cast<void*>((0x7FF612345678));',
    'auto* b = reinterpret_cast<void*>(((0x7FF612345678)));',
    'auto c = static_cast<uint64_t>((0xDEADBEEF));',
    'auto* d = reinterpret_cast<void*>((Compute(0x12345678)));',
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => [x.kind, x.line]), [['offset', 1], ['offset', 2], ['offset', 3]]);
});

// ---- params: a game parameters struct passed to ProcessEvent ----------------

const callBody = (lines) => ['void f(SDK::UObject* obj, SDK::UFunction* fn) {', ...lines, '}'].join('\n');
const PARAMS_CALL = ['SDK::Params::CrHealth_Heal parms{};', 'parms.Amount = 5;', 'obj->ProcessEvent(fn, &parms);'];
const paramsOf = (r) => r.findings.filter((x) => x.kind === 'params');

test('params: a local game parameters struct passed to ProcessEvent is reported at the call', () => {
  const r = run({ 'a.cpp': callBody(PARAMS_CALL) });
  assert.deepEqual(r.findings.map((x) => [x.kind, x.line, x.what]), [['params', 4, 'Params::CrHealth_Heal parms']]);
  assert.match(formatFinding(r.findings[0], 'warning'), /RULE3 params: .*ParmsSize/);
});

test('params: the bare Params:: name, a by-address helper and a reused local count once', () => {
  const r = run({ 'a.cpp': callBody(['Params::CrHealth_Query q;', 'SafeProcessEvent(obj, fn, &q);', 'obj->ProcessEvent(fn, &q);']) });
  assert.deepEqual(r.findings.map((x) => [x.kind, x.line]), [['params', 3]]);
});

test('params: comparing the live size with sizeof before the call is a guard', () => {
  for (const guard of [
    'if (fn->ParmsSize != sizeof(SDK::Params::CrHealth_Heal)) return;',
    'if (sizeof(parms) != fn->ParmsSize) return;',
    'if (g_heal.resolvedSize < sizeof(Params::CrHealth_Heal)) { return; }',
  ]) {
    const r = run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', guard, 'obj->ProcessEvent(fn, &parms);']) });
    assert.deepEqual(paramsOf(r), [], guard);
  }
  const after = run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', 'obj->ProcessEvent(fn, &parms);', 'if (fn->ParmsSize != sizeof(parms)) return;']) });
  assert.equal(paramsOf(after).length, 1);
  const wrong = run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', 'if (fn->ParmsSize != sizeof(SDK::Params::CrHealth_Query)) return;', 'obj->ProcessEvent(fn, &parms);']) });
  assert.equal(paramsOf(wrong).length, 1);
  const noCompare = run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', 'auto live = fn->ParmsSize; auto mine = sizeof(parms);', 'obj->ProcessEvent(fn, &parms);']) });
  assert.equal(paramsOf(noCompare).length, 1);
});

const ROWS = ['PluginFieldSpec g_heal = SR_PARAMS_SIZE(CrHealth, Heal);', 'PluginFieldSpec g_query = SR_PARAMS_SIZE(CrHealth, Query);'];
const withRows = (lines) => [...ROWS, callBody(lines)].join('\n');

test('params: ParamsMatch of the local\'s own row before the call is a guard, ParamsBlockOf is not', () => {
  const match = run({ 'a.cpp': withRows(['SDK::Params::CrHealth_Heal parms{};', 'if (!PluginMap::ParamsMatch(g_heal, { &g_amount })) return;', 'obj->ProcessEvent(fn, &parms);']) });
  assert.deepEqual(paramsOf(match), []);
  const other = run({ 'a.cpp': withRows(['SDK::Params::CrHealth_Heal parms{};', 'if (!PluginMap::ParamsMatch(g_query, { &g_amount })) return;', 'obj->ProcessEvent(fn, &parms);']) });
  assert.equal(paramsOf(other).length, 1, 'a row of another struct clears nothing');
  const block = run({ 'a.cpp': withRows(['PluginMap::ParamsBlock block = PluginMap::ParamsBlockOf(g_heal, { &g_amount });', 'if (!block) return;', 'SDK::Params::CrHealth_Heal parms{};', 'PluginMap::Call(obj, fn, block);', 'obj->ProcessEvent(fn, &parms);']) });
  assert.equal(paramsOf(block).length, 1, 'a block built for another call does not guard a local passed straight on');
  const late = run({ 'a.cpp': withRows(['SDK::Params::CrHealth_Heal parms{};', 'obj->ProcessEvent(fn, &parms);', 'if (!PluginMap::ParamsMatch(g_heal, { &g_amount })) return;']) });
  assert.equal(paramsOf(late).length, 1);
  const routedOnly = run({ 'a.cpp': withRows(['PluginMap::ParamsBlock block = PluginMap::ParamsBlockOf(g_heal, { &g_amount });', 'if (!block) return;', 'PluginMap::Call(obj, fn, block);']) });
  assert.deepEqual(paramsOf(routedOnly), []);
});

test('params: a guard must be a condition that leaves or holds the call', () => {
  const guarded = (lines) => paramsOf(run({ 'a.cpp': withRows(['SDK::Params::CrHealth_Heal parms{};', ...lines]) }));
  assert.equal(guarded(['if (fn->ParmsSize != sizeof(parms)) LOG_WARN("size");', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'warning only');
  assert.equal(guarded(['if (fn->ParmsSize == sizeof(parms)) return;', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'wrong direction, exit');
  assert.equal(guarded(['if (fn->ParmsSize != sizeof(parms)) { obj->ProcessEvent(fn, &parms); }']).length, 1, 'wrong direction, body');
  assert.equal(guarded(['bool ok = fn->ParmsSize == sizeof(parms);', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'never read');
  assert.equal(guarded(['PluginMap::ParamsMatch(g_heal, { &g_amount });', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'result ignored');
  assert.equal(guarded(['if (early) { if (fn->ParmsSize != sizeof(parms)) return; }', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'guard in a closed branch');
  assert.equal(guarded(['if (fn->ParmsSize != sizeof(parms)) { Warn(); } else { }', 'obj->ProcessEvent(fn, &parms);']).length, 1, 'nothing leaves');
  assert.deepEqual(guarded(['if (fn->ParmsSize == sizeof(parms)) { obj->ProcessEvent(fn, &parms); }']), [], 'call in the guarded body');
  assert.deepEqual(guarded(['if (fn->ParmsSize == sizeof(parms)) obj->ProcessEvent(fn, &parms);']), [], 'unbraced body');
  assert.deepEqual(guarded(['if (ready) { if (fn->ParmsSize != sizeof(parms)) return; obj->ProcessEvent(fn, &parms); }']), [], 'guard and call share a block');
  assert.deepEqual(guarded(['fn->ParmsSize == sizeof(parms) && obj->ProcessEvent(fn, &parms);']), [], 'and chain');
  assert.deepEqual(guarded(['if (PluginMap::ParamsMatch(g_heal, { &g_amount })) { obj->ProcessEvent(fn, &parms); }']), [], 'ParamsMatch body');
  assert.deepEqual(guarded(['for (int i = 0; i < 2; ++i) {', 'if (fn->ParmsSize != sizeof(parms)) continue;', 'obj->ProcessEvent(fn, &parms);', '}']), []);
});

test('params: a guard on the row\'s own size counts', () => {
  const fn = (guard) => paramsOf(run({ 'a.cpp': withRows(['SDK::Params::CrHealth_Heal parms{};', guard, 'obj->ProcessEvent(fn, &parms);']) }));
  assert.deepEqual(fn('if (g_heal.resolvedSize != g_heal.size) return;'), []);
  assert.equal(fn('if (g_heal.resolvedSize != g_query.size) return;').length, 1, 'two different rows');
  assert.equal(fn('if (g_query.resolvedSize != g_query.size) return;').length, 1, 'a row of another struct');
  assert.equal(fn('if (g_heal.resolvedSize != 4) return;').length, 1, 'no sizeof and no row size');
});

test('params: a guard clears only its own local', () => {
  const r = run({ 'a.cpp': withRows([
    'SDK::Params::CrHealth_Heal a{};', 'SDK::Params::CrHealth_Query b{};',
    'if (fn->ParmsSize != sizeof(a)) return;',
    'obj->ProcessEvent(fn, &a);', 'obj->ProcessEvent(fn, &b);']) });
  assert.deepEqual(paramsOf(r).map((x) => x.what), ['Params::CrHealth_Query b']);
});

test('params: sibling blocks with the same local name each need a guard', () => {
  const r = run({ 'a.cpp': withRows([
    'if (x) {', 'SDK::Params::CrHealth_Heal parms{};', 'if (fn->ParmsSize != sizeof(parms)) return;', 'obj->ProcessEvent(fn, &parms);', '}',
    'else {', 'SDK::Params::CrHealth_Heal parms{};', 'obj->ProcessEvent(fn, &parms);', '}']) });
  assert.deepEqual(paramsOf(r).map((x) => x.line), [11]);
  const scoped = run({ 'a.cpp': withRows(['{', 'SDK::Params::CrHealth_Heal parms{};', '}', 'obj->ProcessEvent(fn, &parms);']) });
  assert.deepEqual(paramsOf(scoped), [], 'a call after the local\'s block is another name');
});

test('params: other declaration shapes are found', () => {
  const shape = (decl, use = '&parms') => paramsOf(run({ 'a.cpp': callBody([decl, `obj->ProcessEvent(fn, ${use});`]) }));
  assert.equal(shape('auto parms = SDK::Params::CrHealth_Heal{};').length, 1);
  assert.equal(shape('const auto parms = Params::CrHealth_Heal();').length, 1);
  assert.equal(shape('::SDK::Params::CrHealth_Heal parms{};').length, 1);
  assert.equal(shape('Params::CrHealth_Heal other, parms;').length, 1);
  assert.equal(shape('Params::CrHealth_Heal first{}, parms = {};').length, 1);
  assert.equal(shape('Params::CrHealth_Heal parms[2];', 'parms').length, 1);
  assert.equal(shape('Params::CrHealth_Heal parms[2];', '&parms[1]').length, 1);
  assert.deepEqual(shape('Other::SDK::Params::CrHealth_Heal parms{};'), []);
  assert.deepEqual(shape('Params::CrHealth_Heal* parms = nullptr;', 'parms'), []);
});

test('params: the SDK invoke helpers count as ProcessEvent calls', () => {
  const call = (line) => paramsOf(run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', line]) }));
  assert.equal(call('api->InvokeUFunctionByName(obj, "CrHealth", "Heal", &parms);').length, 1);
  assert.equal(call('api->InvokeResolvedUFunction(obj, resolved, &parms);').length, 1);
  assert.deepEqual(call('api->InvokeResolvedUFunction(obj, resolved, block.Data());'), []);
});

test('params: a static_assert on sizeof is not a guard', () => {
  const r = run({ 'a.cpp': [
    'static_assert(sizeof(SDK::Params::CrHealth_Heal) == 0x4, "size");',
    callBody(['static_assert(sizeof(SDK::Params::CrHealth_Heal) == 0x4, "size");', ...PARAMS_CALL]),
  ].join('\n') });
  assert.deepEqual(r.findings.map((x) => [x.kind, x.line]), [['params', 6]]);
});

test('params: a plugin struct of any other name or namespace is ignored', () => {
  const r = run({ 'a.cpp': [
    'struct MyParams { int a; };',
    'namespace Mine { namespace Params { struct CrHealth_Heal { int a; }; } }',
    callBody(['MyParams mine{};', 'obj->ProcessEvent(fn, &mine);', 'Mine::Params::CrHealth_Heal own{};', 'obj->ProcessEvent(fn, &own);', 'Params::NotInTheSdk other{};', 'obj->ProcessEvent(fn, &other);']),
  ].join('\n') });
  assert.deepEqual(paramsOf(r), []);
});

test('params: a struct not passed to a call, a reference parameter and a member access are ignored', () => {
  const r = run({ 'a.cpp': [
    'void g(SDK::Params::CrHealth_Heal& given, SDK::UObject* obj, SDK::UFunction* fn) { obj->ProcessEvent(fn, &given); }',
    callBody(['SDK::Params::CrHealth_Heal parms{};', 'int a = parms.Amount;', 'Use(&parms);', 'obj->ProcessEvent(fn, &other.parms);']),
  ].join('\n') });
  assert.deepEqual(paramsOf(r), []);
});

test('params: an allow entry covers one site and a stale one is reported', () => {
  const allow = { ...ALLOW, exceptions: [{ plugin: 'Fake', file: 'a.cpp', kind: 'params', what: 'Params::CrHealth_Heal parms', reason: 'signature never changes' }] };
  const r = run({ 'a.cpp': callBody(PARAMS_CALL) }, { allow });
  assert.deepEqual(r.findings, []);
  assert.deepEqual(r.allowed.map((x) => [x.kind, x.reason]), [['params', 'signature never changes']]);
  const other = run({ 'a.cpp': callBody(PARAMS_CALL) }, { allow: { ...ALLOW, exceptions: [{ ...allow.exceptions[0], what: 'Params::CrHealth_Query q' }] } });
  assert.equal(paramsOf(other).length, 1);
  assert.equal(other.stale.length, 1);
});

test('params: the dev row fallback block is skipped', () => {
  const r = run({ 'a.cpp': callBody(['#ifdef PLUGIN_DEV_ROW_FALLBACK', ...PARAMS_CALL, '#endif']) });
  assert.deepEqual(paramsOf(r), []);
  const other = run({ 'a.cpp': callBody(['#ifndef PLUGIN_DEV_ROW_FALLBACK', ...PARAMS_CALL, '#endif']) });
  assert.equal(paramsOf(other).length, 1);
});

test('params: lambda, constructor and operator bodies are scanned', () => {
  const lambda = run({ 'a.cpp': callBody(['auto run = [&]() {', ...PARAMS_CALL, '};']) });
  assert.equal(paramsOf(lambda).length, 1);
  const outer = run({ 'a.cpp': callBody(['if (fn->ParmsSize != sizeof(SDK::Params::CrHealth_Heal)) return;', 'auto run = [&]() {', ...PARAMS_CALL, '};']) });
  assert.equal(paramsOf(outer).length, 1, 'a guard outside the lambda does not cover a local declared inside it');
  const inside = run({ 'a.cpp': callBody(['SDK::Params::CrHealth_Heal parms{};', 'if (fn->ParmsSize != sizeof(parms)) return;', 'auto run = [&]() { obj->ProcessEvent(fn, &parms); };']) });
  assert.deepEqual(paramsOf(inside), []);
  const ctor = run({ 'a.cpp': 'Holder::Holder(SDK::UObject* obj, SDK::UFunction* fn) : m_obj(obj) {\n' + PARAMS_CALL.join('\n') + '\n}' });
  assert.equal(paramsOf(ctor).length, 1);
  const call = run({ 'a.cpp': 'void Holder::operator()(SDK::UObject* obj, SDK::UFunction* fn) const {\n' + PARAMS_CALL.join('\n') + '\n}' });
  assert.equal(paramsOf(call).length, 1);
  const eq = run({ 'a.cpp': 'bool Holder::operator==(const Holder& o) const {\nSDK::Params::CrHealth_Heal parms{};\no.obj->ProcessEvent(o.fn, &parms);\nreturn true;\n}' });
  assert.equal(paramsOf(eq).length, 1);
});

test('params: enforce fails, report passes, auto follows PLUGIN_MAP_MIGRATED', () => {
  const body = callBody(PARAMS_CALL);
  assert.equal(run({ 'a.cpp': body }, { mode: 'enforce' }).enforced, true);
  assert.equal(run({ 'a.cpp': body }, { mode: 'report' }).enforced, false);
  assert.equal(run({ 'a.cpp': body }, { mode: 'auto' }).enforced, false);
  assert.equal(run({ 'a.cpp': body, 'm.h': 'static const unsigned kFlags = PLUGIN_MAP_MIGRATED;\n' }, { mode: 'auto' }).enforced, true);
  const f = fixture({ 'a.cpp': body });
  try {
    const base = ['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--allow', f.allowFile];
    assert.equal(main([...base, '--mode', 'enforce']), EXIT_VIOLATION);
    assert.equal(main([...base, '--mode', 'report']), EXIT_OK);
  } finally { f.done(); }
});

const PAT = '48 89 5C 24 ?? 57 48 83 EC 20';
const patternsOf = (r) => r.patterns.map((x) => [x.kind, x.line, x.what]);

test('pattern: a bare byte pattern handed to a scan helper is reported, not a finding', () => {
  const r = run({ 'a.cpp': `void f() {\n  auto a = ResolveRequired("${PAT}");\n}\n` });
  assert.deepEqual(patternsOf(r), [['pattern', 2, '48 89 5C 24 ?? 57 ...']]);
  assert.deepEqual(r.findings, []);
});

test('pattern: a constant and a wrapper function are followed', () => {
  const r = run({ 'a.cpp': `static const char* kPat = "${PAT}";\nvoid* Find(const char* p) { return ResolveOptional(p); }\nvoid f() { Find(kPat); }\n` });
  assert.deepEqual(r.patterns.map((x) => x.line), [3]);
});

test('pattern: a .pattern assignment is reported unless the request names a map key', () => {
  const bare = run({ 'a.cpp': `void f() {\n  PluginScanRequest req{};\n  req.pattern = "${PAT}";\n}\n` });
  assert.equal(bare.patterns.length, 1);
  const keyed = run({ 'a.cpp': `void f() {\n  PluginScanRequest req{};\n  req.flags = PLUGIN_SCAN_FLAG_MAP_KEY;\n  req.pattern = "${PAT}";\n}\n` });
  assert.equal(keyed.patterns.length, 0);
});

test('pattern: a version map lookup carrying the pattern as its fallback is not reported', () => {
  const r = run({ 'a.cpp': `void f() {\n  PluginMap::Function(info, "Key.Name", "${PAT}");\n}\n` });
  assert.equal(r.patterns.length, 0);
});

test('pattern: the dev row fallback block, comments and non-pattern strings are skipped', () => {
  const r = run({ 'a.cpp': [
    'void f() {',
    '#ifdef PLUGIN_DEV_ROW_FALLBACK',
    `  ResolveRequired("${PAT}");`,
    '#endif',
    `  // ResolveRequired("${PAT}");`,
    '  ResolveRequired("3F2504E0-4F89-11D3-9A0C-0305E82C3301");',
    '  ResolveRequired("1.23.2");',
    '}',
  ].join('\n') });
  assert.equal(r.patterns.length, 0);
});

test('pattern: never changes findings or the exit code, and the JSON carries its count', () => {
  const body = `void f() {\n  ResolveRequired("${PAT}");\n}\n`;
  const r = run({ 'a.cpp': body }, { mode: 'enforce' });
  assert.equal(r.enforced, true);
  assert.equal(r.patterns.length, 1);
  assert.deepEqual(r.findings, []);
  const f = fixture({ 'a.cpp': body });
  const out = join(f.root, 'out.json');
  const write = process.stdout.write.bind(process.stdout);
  let text = '';
  process.stdout.write = (s) => { text += s; return true; };
  try {
    const base = ['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--allow', f.allowFile, '--json', out];
    assert.equal(main([...base, '--mode', 'enforce']), EXIT_OK);
    assert.equal(main([...base, '--mode', 'report']), EXIT_OK);
    assert.equal(JSON.parse(readFileSync(out, 'utf8')).patternCount, 1);
  } finally { process.stdout.write = write; f.done(); }
  assert.match(text, /1 pattern\(s\) \(report only\)/);
});

const pats = (files) => run(files).patterns.map((x) => x.line);

test('pattern: a .pattern assignment does not turn a same-named variable into a constant', () => {
  const colliding = `void f() {\n  PluginScanRequest req{};\n  req.pattern = "${PAT}";\n  const char* pattern = "other";\n  ResolveRequired(pattern);\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': colliding }), [3]);
  const lam = `void f() {\n  PluginScanRequest req{};\n  req.flags = PLUGIN_SCAN_FLAG_MAP_KEY;\n  req.pattern = "${PAT}";\n  auto g = [&](const char* pattern) { ResolveRequired(pattern); };\n  g("plain text");\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': lam }), []);
});

test('pattern: a local lambda that forwards its parameter to a scan helper is followed', () => {
  const on = `static const char* kPat = "${PAT}";\nvoid f() {\n  auto find = [&](const char* p) { return ResolveOptional(self, "x", p); };\n  find(kPat);\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': on }), [4]);
  const off = `static const char* kPat = "${PAT}";\nvoid f() {\n  auto find = [&](const char* p) { return Log(p); };\n  find(kPat);\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': off }), []);
});

test('pattern: a file-scope lambda is followed under its own name', () => {
  const src = `static auto find = [](const char* p) { return ResolveOptional(p); };\nvoid f() { find("${PAT}"); }\n`;
  assert.deepEqual(pats({ 'a.cpp': src }), [2]);
});

test('pattern: a request made with PluginMap::Request and a key is keyed', () => {
  const keyed = `void f() {\n  auto r = PluginMap::Request("K.Name", nullptr, kind);\n  r.pattern = "${PAT}";\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': keyed }), []);
  const bare = `void f() {\n  PluginScanRequest r{};\n  r.pattern = "${PAT}";\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': bare }), [3]);
});

test('pattern: a keyed lookup carrying the pattern as its fallback is not reported, a bare scan beside it is', () => {
  const src = `void f() {\n  PluginMap::Function(scanner, self, "K.Name", "${PAT}", PLUGIN_SCAN_FUNCTION_START);\n  ResolveRequired("${PAT}");\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': src }), [3]);
});

test('pattern: keyed-ness is per request, not per function', () => {
  const both = `void f() {\n  PluginScanRequest a{};\n  a.flags = PLUGIN_SCAN_FLAG_MAP_KEY;\n  a.pattern = "${PAT}";\n  PluginScanRequest b{};\n  b.pattern = "${PAT}";\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': both }), [6]);
  const onlyKeyed = `void f() {\n  PluginScanRequest a{};\n  a.flags = PLUGIN_SCAN_FLAG_MAP_KEY;\n  a.pattern = "${PAT}";\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': onlyKeyed }), []);
});

test('pattern: raw strings are read as strings, and a comment opener inside one is not a comment', () => {
  const direct = `void f() {\n  ResolveRequired(self, "h", R"(${PAT})");\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': direct }), [2]);
  const opener = `const char* kMime = R"(\nimage/*\n)";\nvoid f() {\n  ResolveRequired("${PAT}");\n}\n`;
  assert.deepEqual(pats({ 'a.cpp': opener }), [5]);
});

test('pattern: brace-initialised arrays, std::array, ternaries, wrapper chains and positional requests are followed', () => {
  const arr = `static const char* kP[]{"${PAT}"};\nvoid f() { ResolveRequired(kP[0]); }\n`;
  assert.equal(run({ 'a.cpp': arr }).patterns.length, 1);
  const sa = `static std::array<const char*, 2> kP = {"${PAT}", "${PAT}"};\nvoid f() { ResolveRequired(kP[0]); }\n`;
  assert.ok(run({ 'a.cpp': sa }).patterns.length >= 1);
  const tern = `static const char* kA = "${PAT}";\nstatic const char* kB = "${PAT} 90";\nvoid f() { ResolveRequired(server ? kA : kB); }\n`;
  assert.equal(run({ 'a.cpp': tern }).patterns.length, 2);
  const chain = `static const char* kPat = "${PAT}";\nvoid* A(const char* p) { return ResolveOptional(p); }\nvoid* B(const char* q) { return A(q); }\nvoid f() { B(kPat); }\n`;
  assert.deepEqual(pats({ 'a.cpp': chain }), [4]);
  const pos = `void f() {\n  PluginScanRequest r{sizeof(PluginScanRequest), "Hook", "${PAT}", kind};\n}\n`;
  assert.equal(run({ 'a.cpp': pos }).patterns.length, 1);
});

test('pattern: never changes the exit code in enforced, report or auto mode', () => {
  const body = `void f() {\n  ResolveRequired("${PAT}");\n}\n`;
  const f = fixture({ 'a.cpp': body });
  const write = process.stdout.write.bind(process.stdout);
  process.stdout.write = () => true;
  try {
    const base = ['--plugin', 'Fake', '--sdk', f.sdk, '--source', f.src, '--allow', f.allowFile];
    for (const m of ['enforce', 'report', 'auto']) assert.equal(main([...base, '--mode', m]), EXIT_OK, m);
  } finally { process.stdout.write = write; f.done(); }
});

test('pattern: a positional request with a map key flag is not reported', () => {
  const src = `void f() {\n  PluginScanRequest r{sizeof(PluginScanRequest), "Hook", "${PAT}", kind, PLUGIN_SCAN_FLAG_MAP_KEY, "K.Name"};\n}\n`;
  assert.equal(run({ 'a.cpp': src }).patterns.length, 0);
});
