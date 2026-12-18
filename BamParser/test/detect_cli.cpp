// Linux'ta kendi motorumuzu çalıştırır: her dosya için eşleşen kural kimliklerini yazar (YARA çıktısıyla karşılaştırmak için).
#include "../detect.h"
#include <cstdio>
#include <fstream>
#include <iterator>
int main(int argc, char** argv) {
    static qd::Engine eng;
    for (int i = 1; i < argc; i++) {
        std::ifstream in(argv[i], std::ios::binary);
        std::vector<uint8_t> d((std::istreambuf_iterator<char>(in)), {});
        if (d.size() >= (150u << 20)) continue;   // programla aynı sınır
        for (auto& h : eng.Scan(d.data(), d.size())) printf("%s %s\n", h.id.c_str(), argv[i]);
    }
}
