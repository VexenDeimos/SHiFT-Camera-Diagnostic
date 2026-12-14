#pragma once
#include "HookDecode.h"
#include <vector>

namespace diag {
// Deliberately a bounded pattern scan, NOT an x64 instruction decoder. A match
// may occur within an immediate, embedded data, or unreachable instructions.
struct Reference {
    std::size_t offset;
    const char* kind;
    std::uint64_t address;
    bool indirect;
};
inline std::vector<Reference> scanReferences(std::uint64_t ip, std::span<const std::uint8_t> b) {
    std::vector<Reference> result;
    if (b.size()>256) b=b.first(256);
    for (std::size_t i=0;i<b.size();++i) {
        if (ip>UINT64_MAX-i) break;
        const auto at=ip+i;
        const auto remaining=b.subspan(i);
        auto addRelative=[&](unsigned length, std::int64_t disp, const char* kind, bool indirect) {
            if(auto addr=relative(at,length,disp)) result.push_back({i,kind,*addr,indirect});
        };
        if(remaining.size()>=5&&(remaining[0]==0xE8||remaining[0]==0xE9)) {
            std::int32_t d; std::memcpy(&d,remaining.data()+1,4);
            addRelative(5,d,remaining[0]==0xE8?"rel32-call":"rel32-jump",false);
        }
        if(remaining.size()>=6&&remaining[0]==0xFF&&(remaining[1]==0x15||remaining[1]==0x25)) {
            std::int32_t d; std::memcpy(&d,remaining.data()+2,4);
            addRelative(6,d,remaining[1]==0x15?"rip-indirect-call":"rip-indirect-jump",true);
        }
        // mov r64, imm64 followed immediately by call/jmp through that same register.
        if(remaining.size()>=12&&(remaining[0]==0x48||remaining[0]==0x49)&&remaining[1]>=0xB8&&remaining[1]<=0xBF) {
            const unsigned reg=remaining[1]-0xB8;
            const bool high=remaining[0]==0x49;
            const unsigned j=high?11:10;
            if(remaining.size()>=j+2&&(!high||remaining[10]==0x41)&&remaining[j]==0xFF&&
               (remaining[j+1]==0xD0+reg||remaining[j+1]==0xE0+reg)) {
                std::uint64_t value; std::memcpy(&value,remaining.data()+2,8);
                result.push_back({i,remaining[j+1]==0xD0+reg?"mov64-call":"mov64-jump",value,false});
            }
        }
    }
    return result;
}
}
