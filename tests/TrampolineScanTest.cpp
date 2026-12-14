#include "TrampolineScan.h"
#include <array>
#include <cstdlib>
#include <iostream>
void check(bool b){if(!b)std::abort();}
int main(){
 using diag::scanReferences;
 // Prefix observed in v0.1.2 log, followed by synthetic instructions for testing.
 std::vector<std::uint8_t> code{0xF0,0x48,0xFF,0x05,0x98,0,0,0,0x48,0x81,0xEC,0x98,0,0,0,
 0x48,0xB8,0x34,0x12,0,0,0,0,0,0,0xFF,0xD0,0xC3};
 auto refs=scanReferences(0x1000,code);check(refs.size()==1&&refs[0].offset==15&&refs[0].address==0x1234&&!refs[0].indirect);
 refs=scanReferences(0x1000,std::array<std::uint8_t,5>{0xE8,0x10,0,0,0});check(refs.size()==1&&refs[0].address==0x1015);
 refs=scanReferences(0x1000,std::array<std::uint8_t,5>{0xE9,0xFB,0xFF,0xFF,0xFF});check(refs.size()==1&&refs[0].address==0x1000);
 refs=scanReferences(0x1000,std::array<std::uint8_t,6>{0xFF,0x15,0x10,0,0,0});check(refs.size()==1&&refs[0].address==0x1016&&refs[0].indirect);
 refs=scanReferences(0x1000,std::array<std::uint8_t,6>{0xFF,0x25,0,0,0,0});check(refs.size()==1&&refs[0].address==0x1006&&refs[0].indirect);
 refs=scanReferences(0,std::array<std::uint8_t,13>{0x49,0xBB,0x34,0x12,0,0,0,0,0,0,0x41,0xFF,0xE3});check(refs.size()==1&&refs[0].address==0x1234);
 check(scanReferences(0,std::array<std::uint8_t,12>{0x48,0xB8,0x34,0x12,0,0,0,0,0,0,0xFF,0xD1}).empty());
 check(scanReferences(0,std::array<std::uint8_t,3>{0xE8,0,0}).empty());
 check(scanReferences(UINT64_MAX,std::array<std::uint8_t,5>{0xE8,0,0,0,0}).empty());
 check(scanReferences(0,std::array<std::uint8_t,5>{0xE8,0,0,0,0x80}).empty());
 std::vector<std::uint8_t> oversized(260,0x90);oversized[256]=0xE8;check(scanReferences(0x1000,oversized).empty());
 std::cout<<"11/11 bounded reference scan checks passed\n";
}
