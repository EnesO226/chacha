#include <iostream>
#include <vector>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <string>

typedef uint32_t uint;
typedef unsigned char byte;

#define ROUNDS 20
#define ROTL(a,b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d) (             \
    a += b, d ^= a, d = ROTL(d, 16), \
    c += d, b ^= c, b = ROTL(b, 12), \
    a += b, d ^= a, d = ROTL(d,  8), \
    c += d, b ^= c, b = ROTL(b,  7))

static inline uint pack4_le(const byte b[4]) {
    return ((uint)b[0]) |
        ((uint)b[1] << 8) |
        ((uint)b[2] << 16) |
        ((uint)b[3] << 24);
}

void unpack(uint input[16], byte output[64]) {
    for (int i = 0; i < 16; i++) {
        output[i * 4 + 0] = (input[i] & 0xFF);
        output[i * 4 + 1] = ((input[i] >> 8) & 0xFF);
        output[i * 4 + 2] = ((input[i] >> 16) & 0xFF);
        output[i * 4 + 3] = ((input[i] >> 24) & 0xFF);
    }
}

void pack(const byte input[64], uint output[16]) {
    for (size_t i = 0; i < 16; i++) {
        output[i] =
            (uint)input[i * 4 + 0] |
            ((uint)input[i * 4 + 1] << 8) |
            ((uint)input[i * 4 + 2] << 16) |
            ((uint)input[i * 4 + 3] << 24);
    }
}

void build_state(uint state[16], const byte key[32], uint counter, const byte nonce[12]) {
    state[0] = 0x61707865;
    state[1] = 0x3320646e;
    state[2] = 0x79622d32;
    state[3] = 0x6b206574;

    for (int i = 0; i < 8; i++) {
        state[4 + i] = pack4_le(&key[i * 4]);
    }

    state[12] = counter;

    state[13] = pack4_le(&nonce[0]);
    state[14] = pack4_le(&nonce[4]);
    state[15] = pack4_le(&nonce[8]);
}

void Transform(uint out[16], uint in[16]) {
    uint x[16];
    for (int i = 0; i < 16; i++) x[i] = in[i];

    for (int j = 0; j < ROUNDS; j += 2) {
        QR(x[0], x[4], x[8], x[12]);
        QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]);
        QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]);
        QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);
        QR(x[3], x[4], x[9], x[14]);
    }

    for (int k = 0; k < 16; k++)
        out[k] = x[k] + in[k];
}

bool hexToBytes(const std::string& hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2) return false;
    out.clear();
    for (size_t i = 0; i < hex.size(); i += 2) {
        uint8_t byte = (uint8_t)strtol(hex.substr(i, 2).c_str(), nullptr, 16);
        out.push_back(byte);
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc != 6) {
        std::cerr << "Usage: " << argv[0] << " <encrypt|decrypt> <input file> <output file> <64 hex key> <24 hex nonce>\n";
        return 1;
    }

    std::string mode = argv[1];
    std::string inputFile = argv[2];
    std::string outputFile = argv[3];
    std::vector<uint8_t> key, nonce;

    if (!hexToBytes(argv[4], key) || key.size() != 32) {
        std::cerr << "Key must be 32 bytes (64 hex chars).\n";
        return 1;
    }

    if (!hexToBytes(argv[5], nonce) || nonce.size() != 12) {
        std::cerr << "Nonce must be 12 bytes (24 hex chars).\n";
        return 1;
    }

    FILE* fin = nullptr;
    if (fopen_s(&fin, inputFile.c_str(), "rb") != 0) { /* handle error */ }

    FILE* fout = nullptr;
    if (fopen_s(&fout, outputFile.c_str(), "wb") != 0) { /* handle error */ }


    std::vector<uint8_t> buffer(64);
    uint32_t counter = 1;

    while (!feof(fin)) {
        size_t readBytes = fread(buffer.data(), 1, buffer.size(), fin);
        if (readBytes == 0) break;

        uint state[16], block[16];
        build_state(state, key.data(), counter, nonce.data());
        Transform(block, state);

        byte keystream[64];
        unpack(block, keystream);

        for (size_t i = 0; i < readBytes; i++)
            buffer[i] ^= keystream[i];

        fwrite(buffer.data(), 1, readBytes, fout);
        counter++;
    }

    fclose(fin);
    fclose(fout);

    std::cout << mode << "ion complete!\n";
    return 0;
}
