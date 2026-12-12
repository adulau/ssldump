/* Passive TLS and X.509 feature strings follow fanything's FAN/1 format. */
#include <limits.h>
#include <json.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#ifndef _WIN32
#include <arpa/inet.h>
#endif
#include "network.h"
#include "ssl_h.h"
#include "sslprint.h"
#include "fan.h"

static void fan_hex(char *output, const unsigned char *data, size_t len) {
  static const char digits[] = "0123456789abcdef";

  for(size_t i = 0; i < len; i++) {
    output[2 * i] = digits[data[i] >> 4];
    output[2 * i + 1] = digits[data[i] & 15];
  }
  output[2 * len] = '\0';
}

static void fan_emit(ssl_obj *ssl, struct json_object *output, BIO *features,
                     const char *protocol, const char *role,
                     const char *features_key, const char *fingerprint_key) {
  unsigned char digest[32];
  char hash[65], *encoded, *fingerprint;
  char *data;
  long len = BIO_get_mem_data(features, &data);
  int encoded_len, fingerprint_len;

  if(len <= 0 || len > INT_MAX / 2)
    return;
  if(!EVP_Digest(data, (size_t)len, digest, NULL, EVP_sha256(), NULL))
    return;
  fan_hex(hash, digest, sizeof(digest));

  encoded = malloc(4 * ((len + 2) / 3) + 1);
  if(!encoded)
    return;
  encoded_len = EVP_EncodeBlock((unsigned char *)encoded,
                                (const unsigned char *)data, (int)len);
  if(encoded_len < 0) {
    free(encoded);
    return;
  }
  for(int i = 0; i < encoded_len; i++) {
    if(encoded[i] == '+')
      encoded[i] = '-';
    else if(encoded[i] == '/')
      encoded[i] = '_';
  }
  while(encoded_len > 0 && encoded[encoded_len - 1] == '=')
    encoded[--encoded_len] = '\0';

  fingerprint_len = snprintf(NULL, 0, "fan1:%s:%s:passive:%s:sha256:%s",
                             protocol, role, encoded, hash);
  fingerprint = fingerprint_len < 0 ? NULL : malloc((size_t)fingerprint_len + 1);
  if(fingerprint) {
    snprintf(fingerprint, (size_t)fingerprint_len + 1,
             "fan1:%s:%s:passive:%s:sha256:%s", protocol, role, encoded, hash);
    json_object_object_add(output, features_key,
                           json_object_new_string_len(data, (int)len));
    json_object_object_add(output, fingerprint_key,
                           json_object_new_string(fingerprint));
    explain(ssl, "fan1 %s features: %.*s\n", protocol, (int)len, data);
    explain(ssl, "fan1 %s fingerprint: %s\n", protocol, fingerprint);
    free(fingerprint);
  }
  free(encoded);
}

static unsigned fan_uint16(const unsigned char *bytes) {
  return ((unsigned)bytes[0] << 8) | bytes[1];
}

static int fan_is_grease(unsigned value) {
  return (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);
}

static int fan_vector(Data *data, int length_bytes, Data *value) {
  int length;

  if(data->len < length_bytes)
    return 0;
  length = length_bytes == 1 ? data->data[0] : fan_uint16(data->data);
  if(length > data->len - length_bytes)
    return 0;
  value->data = data->data + length_bytes;
  value->len = length;
  data->data += length_bytes + length;
  data->len -= length_bytes + length;
  return 1;
}

static void fan_numbers(BIO *output, Data values, int width) {
  int separator = 0;

  for(int i = 0; i <= values.len - width; i += width) {
    unsigned value = width == 1 ? values.data[i] : fan_uint16(values.data + i);

    if(width == 2 && fan_is_grease(value))
      continue;
    BIO_printf(output, "%s%u", separator ? "-" : "", value);
    separator = 1;
  }
}

static void fan_ascii(BIO *output, const unsigned char *data, int len) {
  for(int i = 0; i < len; i++) {
    if(data[i] < 128)
      BIO_write(output, data + i, 1);
    else
      BIO_puts(output, "\xef\xbf\xbd");
  }
}

static void fan_alpn(BIO *output, Data protocols) {
  int separator = 0;
  Data name;

  while(protocols.len && fan_vector(&protocols, 1, &name)) {
    if(separator)
      BIO_puts(output, ",");
    fan_ascii(output, name.data, name.len);
    separator = 1;
  }
}

void fan_tls_hello(ssl_obj *ssl, Data hello, int server) {
  const char *role = server ? "server" : "client";
  Data ignored, ciphers = {0}, extensions = {0}, body;
  Data groups = {0}, points = {0}, versions = {0}, protocols = {0}, schemes = {0};
  unsigned legacy_version, selected_cipher = 0;
  int separator = 0;
  BIO *features;

  if(hello.len < 34)
    return;
  legacy_version = fan_uint16(hello.data);
  hello.data += 34;
  hello.len -= 34;
  if(!fan_vector(&hello, 1, &ignored))
    return;
  if(server) {
    if(hello.len < 3)
      return;
    selected_cipher = fan_uint16(hello.data);
    hello.data += 3;
    hello.len -= 3;
  } else if(!fan_vector(&hello, 2, &ciphers) || !fan_vector(&hello, 1, &ignored)) {
    return;
  }
  if(hello.len && !fan_vector(&hello, 2, &extensions))
    return;

  features = BIO_new(BIO_s_mem());
  if(!features)
    return;
  BIO_printf(features, "tls|%s|v=%u|c=", role, legacy_version);
  if(server)
    BIO_printf(features, "%u", selected_cipher);
  else
    fan_numbers(features, ciphers, 2);
  BIO_puts(features, "|e=");

  while(extensions.len >= 4) {
    unsigned type = fan_uint16(extensions.data);
    extensions.data += 2;
    extensions.len -= 2;
    if(!fan_vector(&extensions, 2, &body))
      break;
    /* These ServerHello extensions can vary between full and resumed handshakes. */
    if(!fan_is_grease(type) && !(server && (type == 0 || type == 11 || type == 35))) {
      BIO_printf(features, "%s%u", separator ? "-" : "", type);
      separator = 1;
    }
    if(server) {
      if(type == 43 && body.len == 2)
        versions = body;
    } else {
      switch(type) {
        case 10: fan_vector(&body, 2, &groups); break;
        case 11: fan_vector(&body, 1, &points); break;
        case 13: fan_vector(&body, 2, &schemes); break;
        case 16: fan_vector(&body, 2, &protocols); break;
        case 43: fan_vector(&body, 1, &versions); break;
      }
    }
  }

  if(!server) {
    BIO_puts(features, "|g=");
    fan_numbers(features, groups, 2);
    BIO_puts(features, "|p=");
    fan_numbers(features, points, 1);
  }
  BIO_puts(features, "|sv=");
  if(server) {
    if(versions.len)
      BIO_printf(features, "%u", fan_uint16(versions.data));
  } else {
    fan_numbers(features, versions, 2);
    BIO_puts(features, "|alpn=");
    fan_alpn(features, protocols);
    BIO_puts(features, "|sig=");
    fan_numbers(features, schemes, 2);
  }
  fan_emit(ssl, ssl->cur_json_st, features, "tls", role,
           "fan1_tls_features", "fan1_tls_fp");
  BIO_free(features);
}

typedef struct {
  const unsigned char *data;
  int len;
} fan_bytes;

#if OPENSSL_VERSION_MAJOR >= 4
typedef const X509_EXTENSION fan_extension;
#else
typedef X509_EXTENSION fan_extension;
#endif

static int fan_der_value(fan_bytes *source, int *tag, fan_bytes *value) {
  const unsigned char *p = source->data;
  long len;
  int asn1_class, flags;

  if(source->len <= 0)
    return 0;
  flags = ASN1_get_object(&p, &len, tag, &asn1_class, source->len);
  if((flags & 0x81) || *tag >= 31 || len < 0 ||
     len > source->len - (p - source->data))
    return 0;
  *tag |= asn1_class | (flags & V_ASN1_CONSTRUCTED);
  value->data = p;
  value->len = (int)len;
  p += len;
  source->len -= (int)(p - source->data);
  source->data = p;
  return 1;
}

static void fan_bytes_hex(BIO *output, fan_bytes bytes) {
  char hex[129];

  while(bytes.len > 0) {
    int len = bytes.len > 64 ? 64 : bytes.len;

    fan_hex(hex, bytes.data, (size_t)len);
    BIO_write(output, hex, 2 * len);
    bytes.data += len;
    bytes.len -= len;
  }
}

static void fan_shape(BIO *output, fan_bytes bytes) {
  unsigned char digest[32];
  char hex[17];

  if(EVP_Digest(bytes.data, (size_t)bytes.len, digest, NULL, EVP_sha256(), NULL)) {
    fan_hex(hex, digest, 8);
    BIO_puts(output, hex);
  }
}

static void fan_oid(BIO *output, const ASN1_OBJECT *oid) {
  char buffer[96];
  int len = oid ? OBJ_obj2txt(buffer, sizeof(buffer), oid, 1) : 0;

  if(len > 0 && len < (int)sizeof(buffer)) {
    BIO_write(output, buffer, len);
  } else if(len >= (int)sizeof(buffer) && len < INT_MAX) {
    char *text = malloc((size_t)len + 1);

    if(text) {
      OBJ_obj2txt(text, len + 1, oid, 1);
      BIO_write(output, text, len);
      free(text);
    }
  }
}

static void fan_signature_oid(BIO *output, const X509_ALGOR *algorithm) {
  const ASN1_OBJECT *oid = NULL;

  if(algorithm)
    X509_ALGOR_get0(&oid, NULL, NULL, algorithm);
  fan_oid(output, oid);
}

static void fan_name_text(BIO *output, fan_bytes bytes) {
  while(bytes.len > 0) {
    unsigned first = bytes.data[0];
    int width = 0, consumed = 1;

    if(first < 0x80) {
      if(first == '|' || first == ',')
        BIO_puts(output, "\\");
      width = 1;
    } else if(first >= 0xc2 && first <= 0xdf) {
      width = 2;
    } else if(first >= 0xe0 && first <= 0xef) {
      width = 3;
    } else if(first >= 0xf0 && first <= 0xf4) {
      width = 4;
    }

    while(consumed < width && consumed < bytes.len) {
      unsigned next = bytes.data[consumed];
      unsigned min = 0x80, max = 0xbf;

      if(consumed == 1) {
        if(first == 0xe0) min = 0xa0;
        if(first == 0xed) max = 0x9f;
        if(first == 0xf0) min = 0x90;
        if(first == 0xf4) max = 0x8f;
      }
      if(next < min || next > max)
        break;
      consumed++;
    }

    if(consumed == width)
      BIO_write(output, bytes.data, consumed);
    else
      BIO_puts(output, "\xef\xbf\xbd");
    bytes.data += consumed;
    bytes.len -= consumed;
  }
}

static void fan_name(BIO *output, const X509_NAME *name) {
  for(int i = 0; i < X509_NAME_entry_count(name); i++) {
    const X509_NAME_ENTRY *entry = X509_NAME_get_entry(name, i);
    const ASN1_STRING *string = X509_NAME_ENTRY_get_data(entry);
    fan_bytes bytes = {ASN1_STRING_get0_data(string), ASN1_STRING_length(string)};

    if(i)
      BIO_puts(output, ",");
    fan_oid(output, X509_NAME_ENTRY_get_object(entry));
    BIO_puts(output, "=");
    switch(ASN1_STRING_type(string)) {
      case V_ASN1_UTF8STRING:
      case V_ASN1_IA5STRING:
      case V_ASN1_PRINTABLESTRING:
      case V_ASN1_T61STRING:
      case V_ASN1_VISIBLESTRING:
        fan_name_text(output, bytes);
        break;
      case V_ASN1_BMPSTRING: {
        unsigned char *utf8 = NULL;
        int len = ASN1_STRING_to_UTF8(&utf8, string);

        if(len >= 0)
          fan_name_text(output, (fan_bytes){utf8, len});
        OPENSSL_free(utf8);
        break;
      }
      default:
        fan_bytes_hex(output, bytes);
    }
  }
}

static void fan_spki_parameters(BIO *output, const X509_ALGOR *algorithm) {
  unsigned char *der = NULL;
  int len = i2d_X509_ALGOR(algorithm, &der);
  fan_bytes input = {der, len}, sequence, value;
  int tag;

  /* fanything uses the DER value bytes for non-OID parameters. */
  if(fan_der_value(&input, &tag, &sequence) && tag == 0x30 &&
     fan_der_value(&sequence, &tag, &value) && tag == V_ASN1_OBJECT &&
     fan_der_value(&sequence, &tag, &value)) {
    if(tag == V_ASN1_OBJECT) {
      const void *parameter = NULL;
      int parameter_type;

      X509_ALGOR_get0(NULL, &parameter_type, &parameter, algorithm);
      if(parameter_type == V_ASN1_OBJECT)
        fan_oid(output, parameter);
    } else {
      fan_bytes_hex(output, value);
    }
  }
  OPENSSL_free(der);
}

static void fan_san_ip(BIO *output, fan_bytes value) {
  static const unsigned char mapped_prefix[12] = {
      0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
  char text[INET6_ADDRSTRLEN];
  int af = value.len == 4 ? AF_INET : AF_INET6;

  if(value.len == 16 && !memcmp(value.data, mapped_prefix, sizeof(mapped_prefix)) &&
     inet_ntop(AF_INET, value.data + 12, text, sizeof(text))) {
    BIO_printf(output, "::ffff:%s", text);
    return;
  }
  if((value.len != 4 && value.len != 16) ||
     !inet_ntop(af, value.data, text, sizeof(text))) {
    fan_bytes_hex(output, value);
    return;
  }
  if(af == AF_INET6 && strchr(text, '.')) {
    /* ipaddress renders IPv4-compatible addresses in hexadecimal. */
    char *suffix = strrchr(text, ':');

    if(suffix) {
      suffix[1] = '\0';
      BIO_printf(output, "%s%x:%x", text, fan_uint16(value.data + 12),
                 fan_uint16(value.data + 14));
      return;
    }
  }
  BIO_puts(output, text);
}

static void fan_subject_alt_names(BIO *output, fan_bytes input) {
  fan_bytes sequence, value;
  int tag, separator = 0;

  if(!fan_der_value(&input, &tag, &sequence) || tag != 0x30)
    return;
  while(sequence.len) {
    const unsigned char *start = sequence.data;
    const char *label = NULL;

    if(!fan_der_value(&sequence, &tag, &value))
      break;
    if(separator)
      BIO_puts(output, ",");
    separator = 1;
    switch(tag) {
      case 0x81: label = "email:"; break;
      case 0x82: label = "dns:"; break;
      case 0x86: label = "uri:"; break;
      case 0x87:
        BIO_puts(output, "ip:");
        fan_san_ip(output, value);
        break;
      case 0x88: {
        long len = sequence.data - start;
        GENERAL_NAME *name = d2i_GENERAL_NAME(NULL, &start, len);

        BIO_puts(output, "oid:");
        if(name)
          fan_oid(output, name->d.registeredID);
        GENERAL_NAME_free(name);
        break;
      }
      default:
        BIO_printf(output, "gn%d:", tag);
        fan_shape(output, value);
    }
    if(label) {
      BIO_puts(output, label);
      fan_ascii(output, value.data, value.len);
    }
  }
}

static void fan_extended_key_usage(BIO *output, fan_bytes input) {
  EXTENDED_KEY_USAGE *usage = d2i_EXTENDED_KEY_USAGE(NULL, &input.data, input.len);

  for(int i = 0; i < sk_ASN1_OBJECT_num(usage); i++) {
    if(i)
      BIO_puts(output, "-");
    fan_oid(output, sk_ASN1_OBJECT_value(usage, i));
  }
  EXTENDED_KEY_USAGE_free(usage);
}

static void fan_basic_constraints(BIO *output, fan_bytes input) {
  fan_bytes raw = input;
  BASIC_CONSTRAINTS *basic = d2i_BASIC_CONSTRAINTS(NULL, &input.data, input.len);

  if(!basic) {
    fan_bytes_hex(output, raw);
    return;
  }
  BIO_printf(output, "ca:%d,path:", basic->ca != 0);
  if(basic->pathlen) {
    BIGNUM *path = ASN1_INTEGER_to_BN(basic->pathlen, NULL);
    char *text = path ? BN_bn2dec(path) : NULL;

    if(text)
      BIO_puts(output, text);
    OPENSSL_free(text);
    BN_free(path);
  }
  BASIC_CONSTRAINTS_free(basic);
}

static void fan_certificate_policies(BIO *output, fan_bytes input) {
  CERTIFICATEPOLICIES *policies = d2i_CERTIFICATEPOLICIES(NULL, &input.data, input.len);

  for(int i = 0; i < sk_POLICYINFO_num(policies); i++) {
    if(i)
      BIO_puts(output, "-");
    fan_oid(output, sk_POLICYINFO_value(policies, i)->policyid);
  }
  CERTIFICATEPOLICIES_free(policies);
}

static void fan_x509_extensions(BIO *output, X509 *certificate) {
  static const struct {
    const char *field;
    int nid;
    void (*append)(BIO *, fan_bytes);
  } fields[] = {
    {"san", NID_subject_alt_name, fan_subject_alt_names},
    {"ku", NID_key_usage, fan_bytes_hex},
    {"eku", NID_ext_key_usage, fan_extended_key_usage},
    {"bc", NID_basic_constraints, fan_basic_constraints},
    {"ski", NID_subject_key_identifier, fan_shape},
    {"aki", NID_authority_key_identifier, fan_shape},
    {"pol", NID_certificate_policies, fan_certificate_policies},
    {"aia", NID_info_access, fan_shape},
    {"crldp", NID_crl_distribution_points, fan_shape},
    {"nc", NID_name_constraints, fan_shape},
  };

  for(size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    int index = X509_get_ext_by_NID(certificate, fields[i].nid, -1);

    BIO_printf(output, "|%s=", fields[i].field);
    if(index >= 0) {
      fan_extension *ext = X509_get_ext(certificate, index);
      const ASN1_OCTET_STRING *value = X509_EXTENSION_get_data(ext);

      fields[i].append(output, (fan_bytes){ASN1_STRING_get0_data(value),
                                         ASN1_STRING_length(value)});
    }
  }
  BIO_puts(output, "|ext=");
  for(int i = 0; i < X509_get_ext_count(certificate); i++) {
    fan_extension *ext = X509_get_ext(certificate, i);

    BIO_printf(output, "%s%d:", i ? "-" : "", X509_EXTENSION_get_critical(ext) != 0);
    fan_oid(output, X509_EXTENSION_get_object(ext));
  }
}

void fan_x509_certificate(ssl_obj *ssl, struct json_object *output,
                          X509 *certificate, unsigned index, int serial_len) {
  BIO *features = BIO_new(BIO_s_mem());
  const X509_ALGOR *sig = NULL;
  X509_ALGOR *spki = NULL;
  ASN1_OBJECT *spki_oid = NULL;
  const ASN1_BIT_STRING *key = X509_get0_pubkey_bitstr(certificate);
  int days, seconds;

  if(!features)
    return;
  BIO_printf(features, "x509|server|idx=%u|ver=%ld|serial_len=%d|sig=",
             index, X509_get_version(certificate) + 1, serial_len);
  X509_get0_signature(NULL, &sig, certificate);
  fan_signature_oid(features, sig);
  BIO_puts(features, "|tbs_sig=");
  fan_signature_oid(features, X509_get0_tbs_sigalg(certificate));
  BIO_puts(features, "|issuer=");
  fan_name(features, X509_get_issuer_name(certificate));
  BIO_puts(features, "|subject=");
  fan_name(features, X509_get_subject_name(certificate));
  BIO_puts(features, "|valid_days=");
  if(ASN1_TIME_diff(&days, &seconds, X509_get0_notBefore(certificate),
                    X509_get0_notAfter(certificate)))
    BIO_printf(features, "%d", days - (seconds < 0));

  BIO_puts(features, "|spki_alg=");
  if(X509_PUBKEY_get0_param(&spki_oid, NULL, NULL, &spki,
                            X509_get_X509_PUBKEY(certificate))) {
    fan_oid(features, spki_oid);
    BIO_puts(features, "|spki_param=");
    fan_spki_parameters(features, spki);
    BIO_puts(features, "|pk_bits=");
    if(key)
      BIO_printf(features, "%ld", (long)ASN1_STRING_length(key) * 8);
  } else {
    BIO_puts(features, "|spki_param=|pk_bits=");
  }
  fan_x509_extensions(features, certificate);
  fan_emit(ssl, output, features, "x509", "server",
           "fan1_x509_features", "fan1_x509_fp");
  BIO_free(features);
}
