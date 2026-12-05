// tests/test_cert.hpp - generate a self-signed certificate at runtime
// (used by TLS integration tests; only compiled when NETFW_HAS_TLS).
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

// Creates <dir>/test_cert.pem and <dir>/test_key.pem (self-signed,
// CN=localhost, CA:TRUE). Returns {cert_path, key_path}; empty on failure.
inline std::pair<std::string, std::string> generate_selfsigned_cert(
    const std::string& dir) {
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
    X509_gmtime_adj(X509_getm_notAfter(x509), 60 * 60 * 24);
    X509_set_pubkey(x509, pkey);

    X509_NAME* name = X509_get_subject_name(x509);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               reinterpret_cast<const unsigned char*>("localhost"),
                               -1, -1, 0);
    X509_set_issuer_name(x509, name);

    // basicConstraints = CA:TRUE so it can act as its own trust anchor.
    X509V3_CTX ext_ctx;
    X509V3_set_ctx(&ext_ctx, x509, x509, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(
        nullptr, &ext_ctx, NID_basic_constraints, "critical,CA:TRUE");
    if (ext) {
        X509_add_ext(x509, ext, -1);
        X509_EXTENSION_free(ext);
    }

    if (X509_sign(x509, pkey, EVP_get_digestbyname("sha256")) <= 0 &&
        X509_sign(x509, pkey, nullptr) <= 0) {
        X509_free(x509); EVP_PKEY_free(pkey);
        return {};
    }

    const std::string cert_path = dir + "/test_cert.pem";
    const std::string key_path = dir + "/test_key.pem";

    bool ok = true;
    if (BIO* bio = BIO_new_file(cert_path.c_str(), "wb")) {
        ok = PEM_write_bio_X509(bio, x509) == 1;
        BIO_free(bio);
    } else {
        ok = false;
    }
    if (ok) {
        if (BIO* bio = BIO_new_file(key_path.c_str(), "wb")) {
            ok = PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, 0,
                                          nullptr) == 1;
            BIO_free(bio);
        } else {
            ok = false;
        }
    }

    X509_free(x509);
    EVP_PKEY_free(pkey);

    if (!ok)
        return {};
    return {cert_path, key_path};
}

} // namespace testfw