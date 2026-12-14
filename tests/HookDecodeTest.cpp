#include "HookDecode.h"
#include <array>
#include <cstdlib>
#include <iostream>
using diag::decode;
void check(bool ok){if(!ok)std::abort();}
int main(){
 auto a=decode(0x1000,std::array<std::uint8_t,5>{0xe9,0x10,0,0,0});check(a&&a->address==0x1015&&!a->indirect);
 a=decode(0x1000,std::array<std::uint8_t,2>{0xeb,0xfc});check(a&&a->address==0xffe&&!a->indirect);
 a=decode(0x1000,std::array<std::uint8_t,6>{0xff,0x25,0x10,0,0,0});check(a&&a->address==0x1016&&a->indirect);
 a=decode(0,std::array<std::uint8_t,12>{0x48,0xb8,0x34,0x12,0,0,0,0,0,0,0xff,0xe0});check(a&&a->address==0x1234&&!a->indirect);
 a=decode(0,std::array<std::uint8_t,13>{0x49,0xbb,0x34,0x12,0,0,0,0,0,0,0x41,0xff,0xe3});check(a&&a->address==0x1234&&!a->indirect);
 check(!decode(0,std::array<std::uint8_t,2>{0xe9,0}));
 check(!decode(0,std::array<std::uint8_t,3>{0x48,0x89,0xe5}));
 check(!decode(0,std::array<std::uint8_t,2>{0xeb,0x80}));
 check(!decode(UINT64_MAX,std::array<std::uint8_t,2>{0xeb,0}));
 std::cout<<"9/9 hook decoder checks passed\n";
}
