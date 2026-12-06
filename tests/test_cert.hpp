// tests/test_cert.hpp - 运行时生成自签名证书
// （TLS 集成测试使用；仅在 NETFW_HAS_TLS 时编译）。
#pragma once

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cstdio>
#include <string>
#include <utility>

namespace testfw {

// 证书生成参数。默认值与旧 generate_selfsigned_cert(dir) 完全一致：
// CN=localhost、无 SAN、有效期 1 天、文件名 test_cert.pem / test_key.pem。
//
// - cn / san_dns：用于主机名校验矩阵（精确 SAN、通配符、CN 回退）。
// - valid_days  ：负数生成已过期证书（校验链必须在 notAfter 处拒绝）。
// - prefix      ：同一目录下生成多组证书时避免文件名互相覆盖。
// - unrelated_key：把与证书公钥不匹配的私钥写入 key 文件，用于验证
//                  make_context 的 cert/key 配对检查。
struct cert_spec {
    std::string cn = "localhost";
    std::string san_dns;
    int valid_days = 1;
    std::string prefix = "test";
    bool unrelated_key = false;
};

inline std::pair<std::string, std::string> generate_cert(
    const std::string& dir, const cert_spec& spec) {
    EVP_PKEY* pkey = nullptr;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0 ||
        EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        if (pctx) EVP_PKEY_CTX_free(pctx);
        if (pkey) EVP_PKEY_free(pkey);
        return {};
    }
    EVP_PKEY_CTX_free(pctx);

    X509* x509 = X509_new();
    if (!x509) { EVP_PKEY_free(pkey); return {}; }

    X509_set_version(x509, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
    X509_gmtime_adj(X509_getm_notBefore(x509), -60);
    X509_gmtime_adj(X509_getm_notAfter(x509),
                    static_cast<long>(spec.valid_days) * 60 * 60 * 24);
    X509_set_pubkey(x509, pkey);

    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>(
                                   spec.cn.c_str()),
                               -1, -1, 0);
    X509_set_issuer_name(x509, name);

    // basicConstraints = CA:TRUE，使其可以充当自己的信任锚。
    X509V3_CTX ext_ctx;
    X509V3_set_ctx(&ext_ctx, x509, x509, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(
        nullptr, &ext_ctx, NID_basic_constraints, "critical,CA:TRUE");
    if (ext) {
        X509_add_ext(x509, ext, -1);
        X509_EXTENSION_free(ext);
    }

    // 可选 SAN dNSName。用 X509V3_EXT_conf_nid 构造，与 OpenSSL 命令行
    // -addext "subjectAltName=DNS:..." 等价。
    if (!spec.san_dns.empty()) {
        const std::string san_value = "DNS:" + spec.san_dns;
        X509_EXTENSION* san_ext = X509V3_EXT_conf_nid(
            nullptr, &ext_ctx, NID_subject_alt_name, san_value.c_str());
        if (san_ext) {
            X509_add_ext(x509, san_ext, -1);
            X509_EXTENSION_free(san_ext);
        }
    }

    if (X509_sign(x509, pkey, EVP_get_digestbyname("sha256")) <= 0 &&
        X509_sign(x509, pkey, nullptr) <= 0) {
        X509_free(x509); EVP_PKEY_free(pkey);
        return {};
    }

    const std::string cert_path = dir + "/" + spec.prefix + "_cert.pem";
    const std::string key_path = dir + "/" + spec.prefix + "_key.pem";

    // unrelated_key：另生成一把 RSA 私钥写入 key 文件（不用于签名）。
    EVP_PKEY* key_to_write = pkey;
    EVP_PKEY* other = nullptr;
    if (spec.unrelated_key) {
        EVP_PKEY_CTX* octx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (!octx || EVP_PKEY_keygen_init(octx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(octx, 2048) <= 0 ||
            EVP_PKEY_keygen(octx, &other) <= 0) {
            if (octx) EVP_PKEY_CTX_free(octx);
            if (other) EVP_PKEY_free(other);
            X509_free(x509); EVP_PKEY_free(pkey);
            return {};
        }
        EVP_PKEY_CTX_free(octx);
        key_to_write = other;
    }

    bool ok = true;
    if (BIO* bio = BIO_new_file(cert_path.c_str(), "wb")) {
        ok = PEM_write_bio_X509(bio, x509) == 1;
        BIO_free(bio);
    } else {
        ok = false;
    }
    if (ok) {
        if (BIO* bio = BIO_new_file(key_path.c_str(), "wb")) {
            ok = PEM_write_bio_PrivateKey(bio, key_to_write, nullptr, nullptr,
                                          0, 0, nullptr) == 1;
            BIO_free(bio);
        } else {
            ok = false;
        }
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);
    if (other) EVP_PKEY_free(other);

    if (!ok)
        return {};
    return {cert_path, key_path};
}

// 旧接口保留：默认 CN=localhost、无 SAN、文件名 test_*。
inline std::pair<std::string, std::string> generate_selfsigned_cert(
    const std::string& dir, const std::string& san_dns = {}) {
    cert_spec spec;
    spec.san_dns = san_dns;
    return generate_cert(dir, spec);
}

} // namespace testfw
