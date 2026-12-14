#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <shlobj.h>
#include <knownfolders.h>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>
#include "HookDecode.h"
#include "TrampolineScan.h"

// Minimal SFSE ABI, checked against the bundled CommonLibSF Interfaces.h.
struct VersionData { std::uint32_t dataVersion,pluginVersion;char name[256],author[256];std::uint32_t addressIndependence,structureCompatibility,compatibleVersions[16],minimum,reserved1,reserved2; };
static_assert(sizeof(VersionData)==0x25c && offsetof(VersionData,compatibleVersions)==0x210);
constexpr std::uint32_t runtime=0x01100F40; // 1.16.244.0
extern "C" __declspec(dllexport) constinit VersionData SFSEPlugin_Version={1,0x01000000,"SHiFTCameraDiagnostic","VexenDeimos",0,1,{runtime},0,0,0};
struct LoadInterface {std::uint32_t sfseVersion,runtimeVersion,interfaceVersion;void*(*query)(std::uint32_t);std::uint32_t(*handle)();const void*(*info)(const char*);};
struct Message {const char* sender;std::uint32_t type,dataLen;void* data;};
struct Messaging {std::uint32_t version;bool(*listen)(std::uint32_t,const char*,void*);bool(*dispatch)(std::uint32_t,std::uint32_t,void*,std::uint32_t,const char*);};
struct Task {virtual void Run()=0;virtual void Destroy()=0;};
struct Tasks {std::uint32_t version;void(*add)(void*);void(*permanent)(void*);};

namespace {
using Clock=std::chrono::steady_clock;
constexpr std::uintptr_t slotRva=0x4D05BC8+12*sizeof(std::uintptr_t); // from reported SHiFT log, zero-based slot 12
static_assert(sizeof(std::uintptr_t)==8);
struct Module {std::uintptr_t base;std::size_t size;std::string name;bool operator==(const Module&) const=default;};
std::string hex(std::uint64_t n){std::ostringstream s;s<<"0x"<<std::uppercase<<std::hex<<n;return s.str();}
std::string utf8(const wchar_t* p){int n=WideCharToMultiByte(CP_UTF8,0,p,-1,nullptr,0,nullptr,nullptr);if(n<=1)return {};std::string s(n,'\0');if(!WideCharToMultiByte(CP_UTF8,0,p,-1,s.data(),n,nullptr,nullptr))return {};s.pop_back();return s;}
struct Snapshot {std::vector<Module> modules;bool ok=false;};
Snapshot modules(){Snapshot s;HANDLE h=INVALID_HANDLE_VALUE;for(int i=0;i<3;++i){h=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE|TH32CS_SNAPMODULE32,GetCurrentProcessId());if(h!=INVALID_HANDLE_VALUE||GetLastError()!=ERROR_BAD_LENGTH)break;}if(h==INVALID_HANDLE_VALUE)return s;MODULEENTRY32W m{};m.dwSize=sizeof(m);if(Module32FirstW(h,&m)){do{s.modules.push_back({reinterpret_cast<std::uintptr_t>(m.modBaseAddr),m.modBaseSize,utf8(m.szModule)});}while(Module32NextW(h,&m));s.ok=GetLastError()==ERROR_NO_MORE_FILES;}CloseHandle(h);std::sort(s.modules.begin(),s.modules.end(),[](const Module& a,const Module& b){return a.base<b.base;});return s;}
const Module* owner(const std::vector<Module>& ms,std::uintptr_t a){for(const auto& m:ms)if(a>=m.base && a-m.base<m.size)return &m;return nullptr;}
bool region(std::uintptr_t a,std::size_t n,bool execute=false){MEMORY_BASIC_INFORMATION m{};if(!a||!n||!VirtualQuery(reinterpret_cast<void*>(a),&m,sizeof(m))||m.State!=MEM_COMMIT||(m.Protect&PAGE_GUARD))return false;auto p=m.Protect&0xff;bool ex=p==PAGE_EXECUTE_READ||p==PAGE_EXECUTE_READWRITE||p==PAGE_EXECUTE_WRITECOPY;bool rd=ex||p==PAGE_READONLY||p==PAGE_READWRITE||p==PAGE_WRITECOPY;auto b=reinterpret_cast<std::uintptr_t>(m.BaseAddress);return rd&&(!execute||ex)&&a>=b&&a-b<m.RegionSize&&n<=m.RegionSize-(a-b);}
bool read(std::uintptr_t a,void* p,std::size_t n,bool execute=false){SIZE_T got=0;return region(a,n,execute)&&ReadProcessMemory(GetCurrentProcess(),reinterpret_cast<void*>(a),p,n,&got)&&got==n;}
std::string describe(const std::vector<Module>& ms,std::uintptr_t a){if(auto m=owner(ms,a))return m->name+"+"+hex(a-m->base);MEMORY_BASIC_INFORMATION mbi{};if(VirtualQuery(reinterpret_cast<void*>(a),&mbi,sizeof(mbi)))return std::string("UNATTRIBUTED allocation=")+hex(reinterpret_cast<std::uintptr_t>(mbi.AllocationBase))+" type="+hex(mbi.Type)+" protect="+hex(mbi.Protect);return "UNATTRIBUTED";}
struct State {std::mutex mutex;std::ofstream log;std::filesystem::path logPath;bool monitorEnabled=false;std::vector<Module> lastModules;std::string lastChain;Clock::time_point last{},heartbeat{};std::uintptr_t game=0;unsigned long long seq=0;};
// Process-lifetime storage: no engine pointers or callbacks are retained across process exit.
State& state(){static auto* s=new State;return *s;}
void line(State& s,const std::string& v){SYSTEMTIME t{};GetLocalTime(&t);s.log<<std::setfill('0')<<std::setw(2)<<t.wHour<<':'<<std::setw(2)<<t.wMinute<<':'<<std::setw(2)<<t.wSecond<<'.'<<std::setw(3)<<t.wMilliseconds<<" #"<<++s.seq<<" "<<v<<'\n';s.log.flush();}
// A private executable region may be a generated trampoline. Capture a bounded
// byte window, never execute it or infer the writer from a pattern match.
std::string privateReferences(const std::vector<Module>& ms,std::uintptr_t p,std::string& rawDetail) {
    MEMORY_BASIC_INFORMATION m{};
    if(!VirtualQuery(reinterpret_cast<void*>(p),&m,sizeof(m))||m.Type!=MEM_PRIVATE) return {};
    const auto base=reinterpret_cast<std::uintptr_t>(m.BaseAddress);
    if(p<base||p-base>=m.RegionSize) return {};
    std::array<std::uint8_t,256> bytes{};
    const auto n=std::min(bytes.size(),m.RegionSize-(p-base));
    if(!read(p,bytes.data(),n,true)) return " private-window-unreadable";
    std::ostringstream raw;
    raw<<" PRIVATE_BYTES(address="<<hex(p)<<" length="<<hex(n)<<" raw=";
    for(std::size_t i=0;i<n;++i)raw<<std::hex<<std::uppercase<<std::setw(2)<<std::setfill('0')<<unsigned(bytes[i]);
    raw<<")";rawDetail+=raw.str();
    std::ostringstream o;
    unsigned count=0;
    for(const auto& ref:diag::scanReferences(p,std::span(bytes.data(),n))) {
        auto dest=static_cast<std::uintptr_t>(ref.address);
        if(ref.indirect&&!read(dest,&dest,sizeof(dest)))continue;
        // Only report references landing in known executable image memory.
        // They remain unverified candidates, not proven calls or hook owners.
        if(!owner(ms,dest)||!region(dest,1,true))continue;
        if(count++>=32){o<<" candidate-limit";break;}
        o<<" CANDIDATE(offset="<<hex(ref.offset)<<" pattern="<<ref.kind;
        if(ref.indirect)o<<" pointer="<<hex(ref.address);
        o<<" target="<<hex(dest)<<" ["<<describe(ms,dest)<<"])";
    }
    if(!count)o<<" no-image-reference-candidates";
    return o.str();
}
std::string chain(const std::vector<Module>& ms,std::uintptr_t p,std::string& rawDetail) {
    std::ostringstream o;std::vector<std::uintptr_t> seen;
    for(int i=0;i<8;++i){
        if(std::find(seen.begin(),seen.end(),p)!=seen.end()){o<<" LOOP";break;}
        seen.push_back(p);if(i)o<<" -> ";o<<hex(p)<<" ["<<describe(ms,p)<<"]";
        std::array<std::uint8_t,16> bytes{};std::size_t n=0;
        for(std::size_t want=bytes.size();want>0;--want){if(read(p,bytes.data(),want,true)){n=want;break;}}
        if(!n){o<<" unreadable-or-not-executable";break;}
        o<<" bytes=";for(std::size_t j=0;j<n;++j)o<<std::hex<<std::uppercase<<std::setw(2)<<std::setfill('0')<<unsigned(bytes[j]);
        if(!owner(ms,p))o<<privateReferences(ms,p,rawDetail);
        auto jump=diag::decode(p,std::span(bytes.data(),n));if(!jump)break;
        std::uintptr_t next=jump->address;
        if(jump->indirect){o<<" via="<<hex(next);if(!read(next,&next,sizeof(next))){o<<" unreadable-indirect";break;}}
        if(!next){o<<" null-target";break;}p=next;if(i==7)o<<" chain-depth-limit";
    }
    return o.str();
}
void reportModuleChanges(State& s,const std::vector<Module>& current,const char* why) {
    if(current==s.lastModules)return;
    const bool initial=s.lastModules.empty();
    line(s,std::string(initial?"MODULE_MAP_BEGIN reason=":"MODULE_DELTA_BEGIN reason=")+why);
    for(const auto& m:s.lastModules)if(std::find(current.begin(),current.end(),m)==current.end())
        line(s,"MODULE_UNLOAD name="+m.name+" base="+hex(m.base)+" size="+hex(m.size));
    for(const auto& m:current)if(std::find(s.lastModules.begin(),s.lastModules.end(),m)==s.lastModules.end())
        line(s,"MODULE name="+m.name+" base="+hex(m.base)+" size="+hex(m.size));
    line(s,initial?"MODULE_MAP_END":"MODULE_DELTA_END");s.lastModules=current;
}
void sample(const char* why,bool force=false){
    auto& s=state();std::lock_guard lock(s.mutex);if(!s.monitorEnabled||!s.log.is_open()||!s.log)return;
    auto now=Clock::now();if(!force&&now-s.last<std::chrono::milliseconds(250))return;s.last=now;
    auto ms=modules();if(!ms.ok){if(force||now-s.heartbeat>=std::chrono::seconds(10)){line(s,"module snapshot unavailable; no ownership claim");s.heartbeat=now;}return;}
    reportModuleChanges(s,ms.modules,why);
    std::uintptr_t target=0;auto game=owner(ms.modules,s.game);std::string result="slot unreadable/outside game image",rawDetail;
    if(game&&game->base==s.game&&slotRva<=game->size&&sizeof(target)<=game->size-slotRva&&read(s.game+slotRva,&target,sizeof(target)))result=chain(ms.modules,target,rawDetail);
    bool changed=result!=s.lastChain;
    if(force||changed||now-s.heartbeat>=std::chrono::seconds(10)){line(s,"CAMERA_SLOT12 reason="+std::string(why)+" changed="+(changed?"yes":"no")+" slot="+hex(s.game+slotRva)+" "+result+rawDetail);s.lastChain=result;s.heartbeat=now;}
}
void safeSample(const char* why,bool force=false) noexcept {try{sample(why,force);}catch(...){OutputDebugStringA("SHiFTCameraDiagnostic: snapshot failed\n");}}
struct PollTask final:Task {void Run() override {safeSample("poll");}void Destroy() override {delete this;}};
void message(Message* m){if(!m)return;switch(m->type){case 0:safeSample("PostLoad",true);break;case 1:safeSample("PostPostLoad",true);break;case 2:safeSample("PostDataLoad",true);break;case 3:safeSample("PostPostDataLoad",true);break;}}
}
// Do not use DllMain for file I/O. Preload is an explicit SFSE callback.
namespace {
bool tryLogPath(State& s,const std::filesystem::path& dir) {
    std::error_code ec;
    std::filesystem::create_directories(dir,ec);
    if(ec) return false;
    s.log.clear();
    const auto path=dir/"SHiFTCameraDiagnostic.log";
    s.log.open(path,std::ios::trunc);
    if(!s.log.is_open()||!s.log) return false;
    s.logPath=path;
    return true;
}
bool openLog(State& s) {
    if(s.log.is_open()) return bool(s.log);
    PWSTR docs=nullptr;
    const auto hr=SHGetKnownFolderPath(FOLDERID_Documents,0,nullptr,&docs);
    std::filesystem::path dir;
    if(SUCCEEDED(hr)&&docs) dir=docs;
    CoTaskMemFree(docs);
    if(!dir.empty()&&tryLogPath(s,dir/"My Games"/"Starfield"/"SFSE"/"Logs")) return true;
    std::array<wchar_t,32768> temp{};
    const auto n=GetTempPathW(static_cast<DWORD>(temp.size()),temp.data());
    if(n>0&&n<temp.size()&&tryLogPath(s,std::filesystem::path(temp.data()))) {
        line(s,"Primary Documents log unavailable; using TEMP fallback");
        return true;
    }
    OutputDebugStringA("SHiFTCameraDiagnostic: unable to open Documents or TEMP log\n");
    return false;
}
bool recordEntry(const char* phase,const LoadInterface* sfse) {
    auto& s=state();
    std::lock_guard lock(s.mutex);
    if(!openLog(s)) return false;
    line(s,std::string("SHiFTCameraDiagnostic v1.0.0 phase=")+phase+" pid="+std::to_string(GetCurrentProcessId()));
    if(!sfse){line(s,"ERROR: SFSE interface pointer is null");return true;}
    line(s,"SFSE version="+hex(sfse->sfseVersion)+" runtime="+hex(sfse->runtimeVersion)+" expected="+hex(runtime)+" interface="+std::to_string(sfse->interfaceVersion));
    return true;
}
void startupNote(const std::string& v) {auto& s=state();std::lock_guard lock(s.mutex);if(s.log.is_open())line(s,v);}
}
extern "C" __declspec(dllexport) bool SFSEPlugin_Preload(const LoadInterface* sfse) {
    try {recordEntry("Preload",sfse);}catch(...){OutputDebugStringA("SHiFTCameraDiagnostic: preload logging exception\n");}
    // Never probe the camera or register callbacks during preload.
    return true;
}
extern "C" __declspec(dllexport) bool SFSEPlugin_Load(const LoadInterface* sfse) {
    try {
        if(!recordEntry("Load",sfse))return false;
        if(!sfse||sfse->runtimeVersion!=runtime||!sfse->query||!sfse->handle){startupNote("ERROR: unsupported runtime or missing SFSE entry points; monitoring disabled");return false;}
        auto* tasks=static_cast<Tasks*>(sfse->query(4));
        auto* messaging=static_cast<Messaging*>(sfse->query(1));
        const bool taskReady=tasks&&tasks->version==1&&tasks->permanent;
        const bool messageReady=messaging&&messaging->version==1&&messaging->listen;
        startupNote("SFSE task interface="+(tasks?std::to_string(tasks->version):std::string("unavailable"))+" permanent="+(taskReady?"yes":"no"));
        startupNote("SFSE messaging interface="+(messaging?std::to_string(messaging->version):std::string("unavailable"))+" listener="+(messageReady?"yes":"no"));
        auto& s=state();
        s.game=reinterpret_cast<std::uintptr_t>(GetModuleHandleW(nullptr));
        if(!s.game){startupNote("ERROR: game image unavailable; monitoring disabled");return false;}
        s.monitorEnabled=true;
        startupNote("Read-only slot12 candidate RVA="+hex(slotRva)+"; owners are address containment, not proof of writer; private-code candidates are byte-pattern matches, not decoded execution");
        safeSample("Load",true);
        // Allocate before registering callbacks; no failure return after registration.
        auto* task=taskReady?new PollTask:nullptr;
        bool listening=false;
        if(messageReady) listening=messaging->listen(sfse->handle(),"SFSE",reinterpret_cast<void*>(message));
        if(taskReady) tasks->permanent(task);
        startupNote(std::string("Startup status: messaging=")+(listening?"registered":"unavailable")+" polling="+(taskReady?"registered":"unavailable"));
        if(!taskReady) startupNote("WARNING: periodic monitoring unavailable; startup snapshots only");
        return true;
    }catch(...){OutputDebugStringA("SHiFTCameraDiagnostic: load exception\n");try{startupNote("ERROR: exception during initialization");}catch(...){}return true;}
}
