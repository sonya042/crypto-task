#include <iostream>
#include <fstream>
#include <string>
#include <cryptopp/aes.h>
#include <cryptopp/modes.h>
#include <cryptopp/filters.h>
#include <cryptopp/osrng.h>
#include <cryptopp/hex.h>
#include <cryptopp/sha.h>

using namespace std;
using namespace CryptoPP;

int main() {
    cout << "=== Crypto++ Task ===\n\n";
    
    SecByteBlock key(32), iv(AES::BLOCKSIZE);
    AutoSeededRandomPool prng;
    prng.GenerateBlock(key, key.size());
    prng.GenerateBlock(iv, iv.size());
    
    string msg = "Test AES encryption";
    string enc, dec;
    
    CBC_Mode<AES>::Encryption encObj;
    encObj.SetKeyWithIV(key, key.size(), iv);
    StringSource(msg, true, new StreamTransformationFilter(encObj, new StringSink(enc)));
    
    CBC_Mode<AES>::Decryption decObj;
    decObj.SetKeyWithIV(key, key.size(), iv);
    StringSource(enc, true, new StreamTransformationFilter(decObj, new StringSink(dec)));
    
    cout << "[AES] Original : " << msg << "\n";
    cout << "[AES] Decrypted: " << dec << "\n";
    cout << "[AES] Status: " << (msg == dec ? "OK" : "FAIL") << "\n\n";
    
    ofstream("f1.txt") << "data";
    ofstream("f2.txt") << "data";
    ofstream("f3.txt") << "other";
    
    SHA256 sha; byte d1[32], d2[32], d3[32];
    FileSource("f1.txt", true, new HashFilter(sha, new ArraySink(d1, 32)));
    FileSource("f2.txt", true, new HashFilter(sha, new ArraySink(d2, 32)));
    FileSource("f3.txt", true, new HashFilter(sha, new ArraySink(d3, 32)));
    
    HexEncoder he; string h1, h2, h3;
    he.Put(d1, 32); he.MessageEnd(); h1.resize(he.MaxRetrievable()); he.Get((byte*)&h1[0], h1.size());
    he.Put(d2, 32); he.MessageEnd(); h2.resize(he.MaxRetrievable()); he.Get((byte*)&h2[0], h2.size());
    he.Put(d3, 32); he.MessageEnd(); h3.resize(he.MaxRetrievable()); he.Get((byte*)&h3[0], h3.size());
    
    cout << "[HASH] f1.txt : " << h1 << "\n";
    cout << "[HASH] f2.txt : " << h2 << "\n";
    cout << "[HASH] f3.txt : " << h3 << "\n\n";
    cout << "[COMPARE] f1 vs f2: " << (h1==h2 ? "IDENTICAL" : "DIFFERENT") << "\n";
    cout << "[COMPARE] f1 vs f3: " << (h1!=h3 ? "DIFFERENT" : "IDENTICAL") << "\n";
    
    return 0;
}
