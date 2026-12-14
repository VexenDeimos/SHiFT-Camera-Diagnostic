#pragma once
#include <cstdint>
#include <cstring>
#include <span>
#include <optional>
#include <limits>
namespace diag {
struct Jump { std::uint64_t address; bool indirect; };
inline std::optional<std::uint64_t> relative(std::uint64_t ip, std::uint64_t len, std::int64_t disp) {
    if (ip > UINT64_MAX-len) return {};
    auto next=ip+len;
    if(disp<0) { auto n=static_cast<std::uint64_t>(-(disp+1))+1; if(next<n)return {}; return next-n; }
    if(next>UINT64_MAX-static_cast<std::uint64_t>(disp))return {};
    return next+static_cast<std::uint64_t>(disp);
}
inline std::optional<Jump> decode(std::uint64_t ip,std::span<const std::uint8_t> b) {
    auto rel=[&](unsigned n,std::int64_t d,bool ind)->std::optional<Jump>{auto a=relative(ip,n,d); if(!a)return {};return Jump{*a,ind};};
    if(b.size()>=5 && b[0]==0xE9){std::int32_t d;std::memcpy(&d,b.data()+1,4);return rel(5,d,false);}
    if(b.size()>=2 && b[0]==0xEB)return rel(2,static_cast<std::int8_t>(b[1]),false);
    if(b.size()>=6 && b[0]==0xFF && b[1]==0x25){std::int32_t d;std::memcpy(&d,b.data()+2,4);return rel(6,d,true);}
    if(b.size()>=12 && b[0]==0x48 && b[1]==0xB8 && b[10]==0xFF && b[11]==0xE0){std::uint64_t a;std::memcpy(&a,b.data()+2,8);return Jump{a,false};}
    if(b.size()>=13 && b[0]==0x49 && b[1]==0xBB && b[10]==0x41 && b[11]==0xFF && b[12]==0xE3){std::uint64_t a;std::memcpy(&a,b.data()+2,8);return Jump{a,false};}
    return {};
}
}
