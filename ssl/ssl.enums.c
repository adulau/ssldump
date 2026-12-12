#include <json.h>
#include <openssl/md5.h>
#include <openssl/sha.h>
#include "network.h"
#include "ssl_h.h"
#include "sslprint.h"
#include "sslxprint.h"
#ifdef OPENSSL
#include <openssl/ssl.h>
#endif
#include "ssl.enums.h"


static int fan_is_grease(UINT4 v) {
  return ((v & 0x0f0f) == 0x0a0a) && (((v >> 8) & 0xff) == (v & 0xff));
}

static char *print_tls_parameter(ssl_obj *ssl, const char *label,
                                 decoder *table, UINT4 id, UINT4 print_flags) {
  char *name = NULL;

  ssl_lookup_enum(ssl, table, id, &name);
  P_(print_flags) {
    if(name)
      explain(ssl, "%s: %s (0x%04x)\n", label, name, id);
    else
      explain(ssl, "%s: 0x%04x\n", label, id);
  }
  return name;
}

static void add_tls_parameter(ssl_obj *ssl, struct json_object *list,
                              const char *label, decoder *table, UINT4 id) {
  char *name = print_tls_parameter(ssl, label, table, id, SSL_PRINT_ALL);
  struct json_object *entry = json_object_new_object();

  json_object_object_add(entry, "id", json_object_new_int(id));
  if(name)
    json_object_object_add(entry, "name", json_object_new_string(name));
  json_object_array_add(list, entry);
}

static char *fan_append_uint(char *s, UINT4 v) {
  char tmp[16];
  size_t old = s ? strlen(s) : 0;
  snprintf(tmp, sizeof(tmp), "%u", v);
  s = realloc(s, old + strlen(tmp) + (old ? 2 : 1));
  if(!s)
    return NULL;
  if(old) {
    s[old++] = '-';
    s[old] = 0;
  } else {
    s[0] = 0;
  }
  strcat(s, tmp);
  return s;
}

static char *fan_base64url(const char *in) {
  int in_len = strlen(in);
  int out_len = 4 * ((in_len + 2) / 3);
  char *out = calloc(out_len + 1, 1);
  int i;
  if(!out)
    return NULL;
  EVP_EncodeBlock((unsigned char *)out, (const unsigned char *)in, in_len);
  for(i = 0; out[i]; i++) {
    if(out[i] == '+')
      out[i] = '-';
    else if(out[i] == '/')
      out[i] = '_';
  }
  while(out_len > 0 && out[out_len - 1] == '=')
    out[--out_len] = 0;
  return out;
}

static char *fan_sha256_hex(const char *in) {
  EVP_MD_CTX *mdctx;
  unsigned char md_value[EVP_MAX_MD_SIZE];
  unsigned int md_len, i;
  char *hex = calloc(SHA256_DIGEST_LENGTH * 2 + 1, 1);
  if(!hex)
    return NULL;
  mdctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL);
  EVP_DigestUpdate(mdctx, in, strlen(in));
  EVP_DigestFinal_ex(mdctx, md_value, &md_len);
  EVP_MD_CTX_free(mdctx);
  for(i = 0; i < SHA256_DIGEST_LENGTH; i++)
    snprintf(hex + strlen(hex), 3, "%02x", md_value[i]);
  return hex;
}

static char *fan_fingerprint(const char *protocol, const char *role,
                             const char *features) {
  char *b64 = fan_base64url(features);
  char *hex = fan_sha256_hex(features);
  char *fp;
  if(!b64 || !hex) {
    free(b64);
    free(hex);
    return NULL;
  }
  fp = calloc(strlen(protocol) + strlen(role) + strlen(b64) + strlen(hex) + 28,
              1);
  if(fp)
    sprintf(fp, "fan1:%s:%s:passive:%s:sha256:%s", protocol, role, b64, hex);
  free(b64);
  free(hex);
  return fp;
}

static void fan_add_tls_json(ssl_obj *ssl, const char *role,
                             const char *features) {
  char *fp = fan_fingerprint("tls", role, features);
  if(!fp)
    return;
  json_object_object_add(ssl->cur_json_st, "fan1_tls_features",
                         json_object_new_string(features));
  json_object_object_add(ssl->cur_json_st, "fan1_tls_fp",
                         json_object_new_string(fp));
  explain(ssl, "fan1 tls features: %s\n", features);
  explain(ssl, "fan1 tls fingerprint: %s\n", fp);
  free(fp);
}
static int decode_extension(ssl_obj *ssl, int dir, segment *seg, Data *data);
static int decode_server_name(ssl_obj *ssl, int dir, segment *seg, Data *data);
static int decode_ContentType_ChangeCipherSpec(ssl_obj *ssl,
                                               int dir,
                                               segment *seg,
                                               Data *data) {
  struct json_object *jobj;

  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "msg_type",
                         json_object_new_string("ChangeCipherSpec"));

  ssl_process_change_cipher_spec(ssl, ssl->decoder, dir);

  if(dir == DIR_I2R) {
    ssl->i_state = SSL_ST_SENT_CHANGE_CIPHER_SPEC;
  } else {
    ssl->r_state = SSL_ST_SENT_CHANGE_CIPHER_SPEC;
  }

  LF;
  return 0;
}
static int decode_ContentType_Alert(ssl_obj *ssl,
                                    int dir,
                                    segment *seg,
                                    Data *data) {
  int r;
  UINT4 level, description;
  char *name;
  struct json_object *jobj;

  if(ssl->record_encryption == REC_CIPHERTEXT) {
    LF;
    return 0;
  }

  if(data->len != 2) {
    fprintf(stderr, "Wrong length for alert message: %d\n", data->len);
    ERETURN(R_EOD);
  }

  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "msg_type", json_object_new_string("Alert"));
  SSL_DECODE_UINT8(ssl, NULL, 0, data, &level);
  SSL_DECODE_UINT8(ssl, NULL, 0, data, &description);
  LF;
  name = print_tls_parameter(ssl, "level", AlertLevel_decoder, level,
                             SSL_PRINT_ALL);
  if(name)
    json_object_object_add(jobj, "alert_level", json_object_new_string(name));
  name = print_tls_parameter(ssl, "description", AlertDescription_decoder,
                             description, SSL_PRINT_ALL);
  json_object_object_add(jobj, "alert_description_code",
                         json_object_new_int(description));
  if(name)
    json_object_object_add(jobj, "alert_description",
                           json_object_new_string(name));
  return 0;
}
static int decode_ContentType_Handshake(ssl_obj *ssl,
                                        int dir,
                                        segment *seg,
                                        Data *data) {
  extern decoder HandshakeType_decoder[];
  int r;
  UINT4 t, l;
  int rs = 0;
  Data d;
  struct json_object *jobj;

  if(ssl->record_encryption == REC_CIPHERTEXT) {
    LF;
    return 0;
  }

  while(data->len > 0) {
    SSL_DECODE_UINT8(ssl, 0, 0, data, &t);
    SSL_DECODE_UINT24(ssl, 0, 0, data, &l);

    if(data->len < l) {
      fprintf(stderr, "Error: short handshake length: expected %d got %d\n", l,
              data->len);
      ERETURN(R_EOD);
    }

    jobj = ssl->cur_json_st;
    json_object_object_add(jobj, "msg_type",
                           json_object_new_string("Handshake"));

    d.data = data->data;
    d.len = l;
    data->len -= l;
    data->data += l;
    P_(P_HL) {
      if(!rs) {
        LF;
        rs = 1;
      }
    }
    ssl_decode_switch(ssl, HandshakeType_decoder, t, dir, seg, &d);
  }
  return 0;
}
static int decode_ContentType_application_data(ssl_obj *ssl,
                                               int dir,
                                               segment *seg,
                                               Data *data) {
  int r;
  Data d;
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "msg_type",
                         json_object_new_string("application data"));

  SSL_DECODE_OPAQUE_ARRAY(ssl, "data", data->len, 0, data, &d);

  if(NET_print_flags & NET_PRINT_JSON) {
    json_object_object_add(jobj, "msg_data",
                           json_object_new_string_len((char *)d.data, d.len));
  } else
    P_(P_AD) { print_data(ssl, &d); }
  else {
    LF;
  }
  return 0;
}
decoder ContentType_decoder[] = {
    {20, "ChangeCipherSpec", decode_ContentType_ChangeCipherSpec},
    {21, "Alert", decode_ContentType_Alert},
    {22, "Handshake", decode_ContentType_Handshake},
    {23, "application_data", decode_ContentType_application_data},
    {24, "heartbeat", 0},
    {25, "tls12_cid", 0},
    {26, "ACK", 0},
    {27, "return_routability_check", 0},
    {-1}};

static int decode_HandshakeType_HelloRequest(ssl_obj *ssl,
                                             int dir,
                                             segment *seg,
                                             Data *data) {
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("HelloRequest"));

  LF;
  return 0;
}
static int decode_HandshakeType_ClientHello(ssl_obj *ssl,
                                            int dir,
                                            segment *seg,
                                            Data *data) {
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("ClientHello"));

  UINT4 vj, vn, cs, cslen, complen, comp, odd, exlen, ex;
  Data session_id, random;
  int r;
  char *ja3_fp = NULL;
  char *ja3_str = NULL;
  char *ja3_ver_str = NULL;
  char *ja3_cs_str = NULL;
  char *ja3_ex_str = NULL;
  char *ja3_ec_str = NULL;
  char *ja3_ecp_str = NULL;
  char *fan_cs_str = NULL;
  char *fan_ex_str = NULL;

  ssl->cur_ja3_ec_str = NULL;
  ssl->cur_ja3_ecp_str = NULL;

  extern decoder cipher_suite_decoder[];
  extern decoder compression_method_decoder[];
  extern decoder extension_decoder[];

  LF;
  ssl_update_handshake_messages(ssl, data);
  SSL_DECODE_UINT8(ssl, 0, 0, data, &vj);
  SSL_DECODE_UINT8(ssl, 0, 0, data, &vn);

  ja3_ver_str = calloc(7, sizeof(char));
  snprintf(ja3_ver_str, 7, "%u", ((vj & 0xff) << 8) | (vn & 0xff));

  P_(P_HL) {
    explain(ssl, "Version %d.%d ", vj, vn);
    LF;
  }

  SSL_DECODE_OPAQUE_ARRAY(ssl, "random", 32, P_ND, data, &random);
  ssl_set_client_random(ssl->decoder, random.data, random.len);

  SSL_DECODE_OPAQUE_ARRAY(ssl, "session_id", -32, 0, data, &session_id);
  ssl_set_client_session_id(ssl->decoder, session_id.data, session_id.len);

  P_(P_HL) {
    if(session_id.len)
      exdump(ssl, "resume ", &session_id);
  }

  ssl_process_client_session_id(ssl, ssl->decoder, session_id.data,
                                session_id.len);

  P_(P_HL) {
    SSL_DECODE_UINT16(ssl, "cipher Suites len", 0, data, &cslen);
    explain(ssl, "cipher suites\n");

    odd = cslen % 2;
    if(odd) {
      printf("Wrong cipher suites length, fixing ...\n");
      cslen -= odd;
    }

    for(; cslen; cslen -= 2) {
      if(ssl_decode_enum(ssl, 0, 2, cipher_suite_decoder, 0, data, &cs))
        return 1;
      ssl_print_cipher_suite(ssl, (vj << 8) | vn, P_HL, cs);
      if(!ja3_cs_str)
        ja3_cs_str = calloc(7, 1);
      else
        ja3_cs_str = realloc(ja3_cs_str, strlen(ja3_cs_str) + 7);

      snprintf(ja3_cs_str + strlen(ja3_cs_str), 7, "%u-", cs);
      if(!fan_is_grease(cs))
        fan_cs_str = fan_append_uint(fan_cs_str, cs);
      LF;
    }
    if(ja3_cs_str && ja3_cs_str[strlen(ja3_cs_str) - 1] == '-')
      ja3_cs_str[strlen(ja3_cs_str) - 1] = '\0';
  }

  SSL_DECODE_UINT8(ssl, "compressionMethod len", 0, data, &complen);
  if(complen) {
    explain(ssl, "compression methods\n");
    for(; complen; complen--) {
      SSL_DECODE_ENUM(ssl, 0, 1, compression_method_decoder, P_HL, data, &comp);
      LF;
    }
  }

  SSL_DECODE_UINT16(ssl, "extensions len", 0, data, &exlen);
  if(exlen) {
    explain(ssl, "extensions\n");
    while(data->len > 0) {
      SSL_DECODE_UINT16(ssl, "extension type", 0, data, &ex);
      if(!ja3_ex_str)
        ja3_ex_str = calloc(7, 1);
      else
        ja3_ex_str = realloc(ja3_ex_str, strlen(ja3_ex_str) + 7);

      snprintf(ja3_ex_str + strlen(ja3_ex_str), 7, "%u-", ex);
      if(!fan_is_grease(ex))
        fan_ex_str = fan_append_uint(fan_ex_str, ex);

      if(ssl_decode_switch(ssl, extension_decoder, ex, dir, seg, data) ==
         R_NOT_FOUND) {
        decode_extension(ssl, dir, seg, data);
        P_(P_RH) {
          explain(ssl, "Extension type: %u not yet implemented in ssldump\n",
                  ex);
        }
        continue;
      }
      LF;
    }
    if(ja3_ex_str && ja3_ex_str[strlen(ja3_ex_str) - 1] == '-')
      ja3_ex_str[strlen(ja3_ex_str) - 1] = '\0';
  }

  ja3_ec_str = ssl->cur_ja3_ec_str;
  ja3_ecp_str = ssl->cur_ja3_ecp_str;

  if(!ja3_ver_str) {
    ja3_ver_str = calloc(1, 1);
    *ja3_ver_str = '\0';
  }

  if(!ja3_cs_str) {
    ja3_cs_str = calloc(1, 1);
    *ja3_cs_str = '\0';
  }

  if(!ja3_ex_str) {
    ja3_ex_str = calloc(1, 1);
    *ja3_ex_str = '\0';
  }

  if(!ja3_ec_str) {
    ja3_ec_str = calloc(1, 1);
    *ja3_ec_str = '\0';
  }

  if(!ja3_ecp_str) {
    ja3_ecp_str = calloc(1, 1);
    *ja3_ecp_str = '\0';
  }

  int ja3_str_len = strlen(ja3_ver_str) + 1 + strlen(ja3_cs_str) + 1 +
                    strlen(ja3_ex_str) + 1 + strlen(ja3_ec_str) + 1 +
                    strlen(ja3_ecp_str) + 1;
  ja3_str = calloc(ja3_str_len, 1);
  snprintf(ja3_str, ja3_str_len, "%s,%s,%s,%s,%s", ja3_ver_str, ja3_cs_str,
           ja3_ex_str, ja3_ec_str, ja3_ecp_str);

  EVP_MD_CTX *mdctx;
  const EVP_MD *md;
  unsigned char md_value[EVP_MAX_MD_SIZE];
  unsigned int md_len, i;

  md = EVP_get_digestbyname("MD5");
  mdctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(mdctx, md, NULL);
  EVP_DigestUpdate(mdctx, ja3_str, strlen(ja3_str));
  EVP_DigestFinal_ex(mdctx, md_value, &md_len);
  EVP_MD_CTX_free(mdctx);

  ja3_fp = calloc(33, 1);
  *ja3_fp = '\0';
  for(i = 0; i < 16; i++) {
    snprintf(ja3_fp + strlen(ja3_fp), 3, "%02x", md_value[i]);
  }

  json_object_object_add(jobj, "ja3_str", json_object_new_string(ja3_str));
  json_object_object_add(jobj, "ja3_fp", json_object_new_string(ja3_fp));

  {
    int fan_len = strlen(ja3_ver_str) + strlen(fan_cs_str ? fan_cs_str : "") +
                  strlen(fan_ex_str ? fan_ex_str : "") + strlen(ja3_ec_str) +
                  strlen(ja3_ecp_str) + 64;
    char *fan_features = calloc(fan_len, 1);
    snprintf(fan_features, fan_len,
             "tls|client|v=%s|c=%s|e=%s|g=%s|p=%s|sv=|alpn=|sig=",
             ja3_ver_str, fan_cs_str ? fan_cs_str : "",
             fan_ex_str ? fan_ex_str : "", ja3_ec_str, ja3_ecp_str);
    fan_add_tls_json(ssl, "client", fan_features);
    free(fan_features);
  }

  explain(ssl, "ja3 string: %s\n", ja3_str);
  explain(ssl, "ja3 fingerprint: %s\n", ja3_fp);

  free(ja3_fp);
  free(ja3_str);
  free(ja3_ver_str);
  free(ja3_cs_str);
  free(ja3_ex_str);
  free(ja3_ec_str);
  free(ja3_ecp_str);
  free(fan_cs_str);
  free(fan_ex_str);

  return 0;
}
static int decode_HandshakeType_ServerHello(ssl_obj *ssl,
                                            int dir,
                                            segment *seg,
                                            Data *data) {
  int r;
  Data rnd, session_id;
  UINT4 vj, vn, exlen, ex;
  char *ja3s_fp = NULL;
  char *ja3s_str = NULL;
  char *ja3s_ver_str = NULL;
  char *ja3s_c_str = NULL;
  char *ja3s_ex_str = NULL;
  char *fan_ex_str = NULL;

  extern decoder extension_decoder[];

  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("ServerHello"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  SSL_DECODE_UINT8(ssl, 0, 0, data, &vj);
  SSL_DECODE_UINT8(ssl, 0, 0, data, &vn);

  ja3s_ver_str = calloc(7, sizeof(char));
  snprintf(ja3s_ver_str, 7, "%u", ((vj & 0xff) << 8) | (vn & 0xff));

  ssl->version = vj * 256 + vn;
  P_(P_HL) {
    explain(ssl, "Version %d.%d ", vj, vn);
    LF;
  }

  SSL_DECODE_OPAQUE_ARRAY(ssl, "random", 32, P_ND, data, &rnd);
  ssl_set_server_random(ssl->decoder, rnd.data, rnd.len);
  SSL_DECODE_OPAQUE_ARRAY(ssl, "session_id", -32, P_HL, data, &session_id);
  SSL_DECODE_ENUM(ssl, "cipherSuite", 2, cipher_suite_decoder, 0, data,
                  &ssl->cipher_suite);
  P_(P_HL) {
    explain(ssl, "cipherSuite ");
    ssl_print_cipher_suite(ssl, ssl->version, P_HL, ssl->cipher_suite);
  }
  ssl_find_cipher(ssl->cipher_suite, &ssl->cs);

  ja3s_c_str = calloc(6, 1);
  snprintf(ja3s_c_str, 6, "%u", ssl->cipher_suite);

  P_(P_HL) LF;
  SSL_DECODE_ENUM(ssl, "compressionMethod", 1, compression_method_decoder, P_HL,
                  data, 0);
  P_(P_HL) LF;

  SSL_DECODE_UINT16(ssl, "extensions len", 0, data, &exlen);
  if(exlen) {
    explain(ssl, "extensions\n");
    while(data->len) {
      SSL_DECODE_UINT16(ssl, "extension type", 0, data, &ex);
      if(!ja3s_ex_str)
        ja3s_ex_str = calloc(7, 1);
      else
        ja3s_ex_str = realloc(ja3s_ex_str, strlen(ja3s_ex_str) + 7);

      snprintf(ja3s_ex_str + strlen(ja3s_ex_str), 7, "%u-", ex);
      if(!fan_is_grease(ex))
        fan_ex_str = fan_append_uint(fan_ex_str, ex);

      if(ssl_decode_switch(ssl, extension_decoder, ex, dir, seg, data) ==
         R_NOT_FOUND) {
        decode_extension(ssl, dir, seg, data);
        P_(P_RH) {
          explain(ssl, "Extension type: %u not yet implemented in ssldump,\n",
                  ex);
        }
        continue;
      }
      LF;
    }
    if(ja3s_ex_str && ja3s_ex_str[strlen(ja3s_ex_str) - 1] == '-')
      ja3s_ex_str[strlen(ja3s_ex_str) - 1] = '\0';
  }

  if(ssl->version == TLSV13_VERSION) {
    // tls version is known in server hello for tls1.3 hence generate keying
    // material here
    ssl_tls13_generate_keying_material(ssl, ssl->decoder);
  }

  ssl_process_server_session_id(ssl, ssl->decoder, session_id.data,
                                session_id.len);

  if(!ja3s_ver_str) {
    ja3s_ver_str = calloc(1, 1);
    *ja3s_ver_str = '\0';
  }

  if(!ja3s_c_str) {
    ja3s_c_str = calloc(1, 1);
    *ja3s_c_str = '\0';
  }

  if(!ja3s_ex_str) {
    ja3s_ex_str = calloc(1, 1);
    *ja3s_ex_str = '\0';
  }

  int ja3s_str_len = strlen(ja3s_ver_str) + 1 + strlen(ja3s_c_str) + 1 +
                     strlen(ja3s_ex_str) + 1;
  ja3s_str = calloc(ja3s_str_len, 1);
  snprintf(ja3s_str, ja3s_str_len, "%s,%s,%s", ja3s_ver_str, ja3s_c_str,
           ja3s_ex_str);

  EVP_MD_CTX *mdctx;
  const EVP_MD *md;
  unsigned char md_value[EVP_MAX_MD_SIZE];
  unsigned int md_len, i;

  md = EVP_get_digestbyname("MD5");
  mdctx = EVP_MD_CTX_new();
  EVP_DigestInit_ex(mdctx, md, NULL);
  EVP_DigestUpdate(mdctx, ja3s_str, strlen(ja3s_str));
  EVP_DigestFinal_ex(mdctx, md_value, &md_len);
  EVP_MD_CTX_free(mdctx);

  ja3s_fp = calloc(33, 1);
  *ja3s_fp = '\0';
  for(i = 0; i < 16; i++) {
    snprintf(ja3s_fp + strlen(ja3s_fp), 3, "%02x", md_value[i]);
  }

  json_object_object_add(jobj, "ja3s_str", json_object_new_string(ja3s_str));
  json_object_object_add(jobj, "ja3s_fp", json_object_new_string(ja3s_fp));

  {
    int fan_len = strlen(ja3s_ver_str) + strlen(ja3s_c_str) +
                  strlen(fan_ex_str ? fan_ex_str : "") + 48;
    char *fan_features = calloc(fan_len, 1);
    snprintf(fan_features, fan_len, "tls|server|v=%s|c=%s|e=%s|sv=",
             ja3s_ver_str, ja3s_c_str, fan_ex_str ? fan_ex_str : "");
    fan_add_tls_json(ssl, "server", fan_features);
    free(fan_features);
  }

  explain(ssl, "ja3s string: %s\n", ja3s_str);
  explain(ssl, "ja3s fingerprint: %s\n", ja3s_fp);

  free(ja3s_fp);
  free(ja3s_str);
  free(ja3s_ver_str);
  free(ja3s_c_str);
  free(ja3s_ex_str);
  free(fan_ex_str);

  return 0;
}
static int decode_HandshakeType_Certificate(ssl_obj *ssl,
                                            int dir,
                                            segment *seg,
                                            Data *data) {
  UINT4 len, exlen, ex;
  Data cert;
  int r;

  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("Certificate"));
  extern decoder extension_decoder[];

  LF;
  ssl_update_handshake_messages(ssl, data);
  if(ssl->version == TLSV13_VERSION) {
    SSL_DECODE_OPAQUE_ARRAY(ssl, "certificate request context", -((1 << 7) - 1),
                            0, data, NULL);
  }
  SSL_DECODE_UINT24(ssl, "certificates len", 0, data, &len);

  json_object_object_add(jobj, "cert_chain", json_object_new_array());

  while(len) {
    SSL_DECODE_OPAQUE_ARRAY(ssl, "certificate", -((1 << 23) - 1), 0, data,
                            &cert);
    sslx_print_certificate(ssl, &cert, P_ND);
    len -= (cert.len + 3);
    if(ssl->version == TLSV13_VERSION) {  // TLS 1.3 has certificate extensions
      SSL_DECODE_UINT16(ssl, "certificate extensions len", 0, data, &exlen);
      len -= 2;
      while(exlen) {
        SSL_DECODE_UINT16(ssl, "extension type", 0, data, &ex);
        len -= (2 + ex);
        if(ssl_decode_switch(ssl, extension_decoder, ex, dir, seg, data) ==
           R_NOT_FOUND) {
          decode_extension(ssl, dir, seg, data);
          P_(P_RH) {
            explain(ssl, "Extension type: %u not yet implemented in ssldump\n",
                    ex);
          }
          continue;
        }
        LF;
      }
    }
  }

  return 0;
}

static int decode_HandshakeType_SessionTicket(ssl_obj *ssl,
                                              int dir,
                                              segment *seg,
                                              Data *data) {
  int r;
  UINT4 exlen, ex, val;
  extern decoder extension_decoder[];

  SSL_DECODE_UINT32(ssl, "ticket_lifetime", P_HL, data, &val);
  if(ssl->version == TLSV13_VERSION) {
    SSL_DECODE_UINT32(ssl, "ticket_age_add", P_HL, data, &val);
    SSL_DECODE_OPAQUE_ARRAY(ssl, "ticket_nonce", -((1 << 7) - 1), P_ND, data,
                            NULL);
  }
  SSL_DECODE_OPAQUE_ARRAY(ssl, "ticket", -((1 << 15) - 1), P_ND, data, NULL);
  if(ssl->version == TLSV13_VERSION) {
    SSL_DECODE_UINT16(ssl, "exlen", 0, data, &exlen);
    if(exlen) {
      while(data->len) {
        SSL_DECODE_UINT16(ssl, "extension type", 0, data, &ex);
        if(ssl_decode_switch(ssl, extension_decoder, ex, dir, seg, data) ==
           R_NOT_FOUND) {
          if((r = decode_extension(ssl, dir, seg, data)))
            ERETURN(r);
          P_(P_RH) {
            explain(ssl, "Extension type: %u not yet implemented in ssldump\n",
                    ex);
          }
          continue;
        }
        LF;
      }
    }
  }
  return 0;
}

static int decode_HandshakeType_EncryptedExtensions(ssl_obj *ssl,
                                                    int dir,
                                                    segment *seg,
                                                    Data *data) {
  int r;
  UINT4 exlen, ex;
  extern decoder extension_decoder[];

  SSL_DECODE_UINT16(ssl, 0, 0, data, &exlen);
  LF;
  if(exlen) {
    while(data->len) {
      SSL_DECODE_UINT16(ssl, "extension type", 0, data, &ex);
      if(ssl_decode_switch(ssl, extension_decoder, ex, dir, seg, data) ==
         R_NOT_FOUND) {
        decode_extension(ssl, dir, seg, data);
        P_(P_RH) {
          explain(ssl, "Extension type: %u not yet implemented in ssldump\n",
                  ex);
        }
        continue;
      }
      LF;
    }
  }
  return 0;
}

extern decoder supported_groups_decoder[];

static decoder ec_curve_types_decoder[] = {
    {1, "explicit_prime", 0},
    {2, "explicit_char2", 0},
    {3, "named_curve", 0},
    {-1}};

static int decode_server_key_exchange_params(ssl_obj *ssl, Data *data) {
  int r;
  UINT4 curve_type, group;

  switch(ssl->cs->kex) {
    case KEX_DH:
      SSL_DECODE_OPAQUE_ARRAY(ssl, "DH_p", -65535, P_ND, data, 0);
      SSL_DECODE_OPAQUE_ARRAY(ssl, "DH_g", -65535, P_ND, data, 0);
      SSL_DECODE_OPAQUE_ARRAY(ssl, "DH_Ys", -65535, P_ND, data, 0);
      break;
    case KEX_RSA:
      SSL_DECODE_OPAQUE_ARRAY(ssl, "RSA_modulus", -65535, P_ND, data, 0);
      SSL_DECODE_OPAQUE_ARRAY(ssl, "RSA_exponent", -65535, P_ND, data, 0);
      break;
    case KEX_ECDH:
      SSL_DECODE_UINT8(ssl, "curve_type", 0, data, &curve_type);
      print_tls_parameter(ssl, "curve_type", ec_curve_types_decoder, curve_type,
                          P_ND);
      if(curve_type != 3) {
        P_(P_ND) { explain(ssl, "Unsupported EC curve type %u\n", curve_type); }
        return R_BAD_DATA;
      }
      SSL_DECODE_UINT16(ssl, "named_group", 0, data, &group);
      P_(P_ND) {
        char *name;
        if(ssl_lookup_enum(ssl, supported_groups_decoder, group, &name))
          explain(ssl, "named_group = 0x%04x\n", group);
        else
          explain(ssl, "named_group = %s\n", name);
      }
      SSL_DECODE_OPAQUE_ARRAY(ssl, "ECPoint", -255, P_ND, data, 0);
      break;
  }
  return 0;
}

static int decode_HandshakeType_ServerKeyExchange(ssl_obj *ssl,
                                                  int dir,
                                                  segment *seg,
                                                  Data *data) {
  int r;
  UINT4 signature_type;
  struct json_object *jobj = ssl->cur_json_st;

  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("ServerKeyExchange"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  if(!ssl->cs)
    return 0;

  P_(P_ND) { explain(ssl, "params\n"); }
  INDENT_INCR;
  r = decode_server_key_exchange_params(ssl, data);
  INDENT_POP;
  if(r || ssl->cs->sig == SIG_NONE)
    return r;

  if(ssl->version == TLSV12_VERSION) {
    SSL_DECODE_UINT16(ssl, "signature_scheme", 0, data, &signature_type);
    P_(P_ND) { explain(ssl, "signature_scheme = 0x%04x\n", signature_type); }
  }
  SSL_DECODE_OPAQUE_ARRAY(ssl, "signature", -65535, P_ND, data, 0);
  return 0;
}
static int decode_HandshakeType_CertificateRequest(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  UINT4 len, type, algorithm;
  Data algorithms, authorities, ca;
  int r;
  struct json_object *jobj = ssl->cur_json_st;

  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("CertificateRequest"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  SSL_DECODE_UINT8(ssl, "certificate_types len", 0, data, &len);
  for(; len; len--) {
    SSL_DECODE_UINT8(ssl, "certificate_types", 0, data, &type);
    P_(P_HL) {
      char *name;
      if(ssl_lookup_enum(ssl, client_certificate_type_decoder, type, &name))
        explain(ssl, "certificate_types 0x%02x\n", type);
      else
        explain(ssl, "certificate_types %s\n", name);
    }
  }

  if(ssl->version == TLSV12_VERSION) {
    SSL_DECODE_OPAQUE_ARRAY(ssl, "supported_signature_algorithms", -65535, 0,
                            data, &algorithms);
    if(algorithms.len < 2 || algorithms.len % 2)
      return R_BAD_DATA;
    while(algorithms.len) {
      SSL_DECODE_UINT16(ssl, "signature_algorithm", 0, &algorithms, &algorithm);
      P_(P_HL) { explain(ssl, "signature_algorithm = 0x%04x\n", algorithm); }
    }
  }

  SSL_DECODE_OPAQUE_ARRAY(ssl, "certificate_authorities", -65535, 0, data,
                          &authorities);
  while(authorities.len) {
    SSL_DECODE_OPAQUE_ARRAY(ssl, "certificate_authority", -65535, 0,
                            &authorities, &ca);
    explain(ssl, "certificate_authority\n");
    INDENT_INCR;
    sslx_print_dn(ssl, &ca, P_HL);
    INDENT_POP;
  }
  return 0;
}
static int decode_HandshakeType_ServerHelloDone(ssl_obj *ssl,
                                                int dir,
                                                segment *seg,
                                                Data *data) {
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("ServerHelloDone"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  return 0;
}
static decoder signature_scheme_decoder[] = {
    {0x0201, "rsa_pkcs1_sha1", 0},
    {0x0203, "ecdsa_sha1", 0},
    {0x0401, "rsa_pkcs1_sha256", 0},
    {0x0403, "ecdsa_secp256r1_sha256", 0},
    {0x0420, "rsa_pkcs1_sha256_legacy", 0},
    {0x0501, "rsa_pkcs1_sha384", 0},
    {0x0503, "ecdsa_secp384r1_sha384", 0},
    {0x0520, "rsa_pkcs1_sha384_legacy", 0},
    {0x0601, "rsa_pkcs1_sha512", 0},
    {0x0603, "ecdsa_secp521r1_sha512", 0},
    {0x0620, "rsa_pkcs1_sha512_legacy", 0},
    {0x0704, "eccsi_sha256", 0},
    {0x0705, "iso_ibs1", 0},
    {0x0706, "iso_ibs2", 0},
    {0x0707, "iso_chinese_ibs", 0},
    {0x0708, "sm2sig_sm3", 0},
    {0x0709, "gostr34102012_256a", 0},
    {0x070a, "gostr34102012_256b", 0},
    {0x070b, "gostr34102012_256c", 0},
    {0x070c, "gostr34102012_256d", 0},
    {0x070d, "gostr34102012_512a", 0},
    {0x070e, "gostr34102012_512b", 0},
    {0x070f, "gostr34102012_512c", 0},
    {0x0710, "bign-with-hbelt", 0},
    {0x0711, "bign-with-bash384", 0},
    {0x0712, "bign-with-bash512", 0},
    {0x0804, "rsa_pss_rsae_sha256", 0},
    {0x0805, "rsa_pss_rsae_sha384", 0},
    {0x0806, "rsa_pss_rsae_sha512", 0},
    {0x0807, "ed25519", 0},
    {0x0808, "ed448", 0},
    {0x0809, "rsa_pss_pss_sha256", 0},
    {0x080a, "rsa_pss_pss_sha384", 0},
    {0x080b, "rsa_pss_pss_sha512", 0},
    {0x081a, "ecdsa_brainpoolP256r1tls13_sha256", 0},
    {0x081b, "ecdsa_brainpoolP384r1tls13_sha384", 0},
    {0x081c, "ecdsa_brainpoolP512r1tls13_sha512", 0},
    {0x0904, "mldsa44", 0},
    {0x0905, "mldsa65", 0},
    {0x0906, "mldsa87", 0},
    {0x0911, "slhdsa_sha2_128s", 0},
    {0x0912, "slhdsa_sha2_128f", 0},
    {0x0913, "slhdsa_sha2_192s", 0},
    {0x0914, "slhdsa_sha2_192f", 0},
    {0x0915, "slhdsa_sha2_256s", 0},
    {0x0916, "slhdsa_sha2_256f", 0},
    {0x0917, "slhdsa_shake_128s", 0},
    {0x0918, "slhdsa_shake_128f", 0},
    {0x0919, "slhdsa_shake_192s", 0},
    {0x091a, "slhdsa_shake_192f", 0},
    {0x091b, "slhdsa_shake_256s", 0},
    {0x091c, "slhdsa_shake_256f", 0},
    {-1}};

static int decode_HandshakeType_CertificateVerify(ssl_obj *ssl,
                                                  int dir,
                                                  segment *seg,
                                                  Data *data) {
  int r;
  UINT4 signature_type;

  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("CertificateVerify"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  if(ssl->version == TLSV12_VERSION || ssl->version == TLSV13_VERSION) {
    char *name;

    SSL_DECODE_UINT16(ssl, "signature_type", 0, data, &signature_type);
    name = print_tls_parameter(ssl, "signature_scheme", signature_scheme_decoder,
                               signature_type, P_HL);
    json_object_object_add(jobj, "signature_scheme_id",
                           json_object_new_int(signature_type));
    if(name)
      json_object_object_add(jobj, "signature_scheme",
                             json_object_new_string(name));
  }
  SSL_DECODE_OPAQUE_ARRAY(ssl, "Signature", -65535, P_HL, data, 0);
  return 0;
}
static int decode_HandshakeType_ClientKeyExchange(ssl_obj *ssl,
                                                  int dir,
                                                  segment *seg,
                                                  Data *data) {
  int r;
  Data pms;

  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("ClientKeyExchange"));

  LF;
  ssl_update_handshake_messages(ssl, data);
  if(ssl->cs) {
    switch(ssl->cs->kex) {
      case KEX_RSA:
        if(ssl->version > 768) {
          SSL_DECODE_OPAQUE_ARRAY(ssl, "EncryptedPreMasterSecret",
                                  -((1 << 15) - 1), P_ND, data, &pms);

        } else {
          SSL_DECODE_OPAQUE_ARRAY(ssl, "EncryptedPreMasterSecret", data->len,
                                  P_ND, data, &pms);
        }
        ssl_process_client_key_exchange(ssl, ssl->decoder, pms.data, pms.len);

        break;
      case KEX_DH:
        if(data->len)
          SSL_DECODE_OPAQUE_ARRAY(ssl, "DiffieHellmanClientPublicValue",
                                  -65535, P_HL, data, 0);
        ssl_process_client_key_exchange(ssl, ssl->decoder, NULL, 0);
        break;
      case KEX_ECDH:
        if(data->len)
          SSL_DECODE_OPAQUE_ARRAY(ssl, "ECPoint", -255, P_HL, data, 0);
        ssl_process_client_key_exchange(ssl, ssl->decoder, NULL, 0);
        break;
    }
  }
  return 0;
}
static int decode_HandshakeType_Finished(ssl_obj *ssl,
                                         int dir,
                                         segment *seg,
                                         Data *data) {
  int r;

  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "handshake_type",
                         json_object_new_string("Finished"));

  LF;
  switch(ssl->version) {
    case 0x300:
      SSL_DECODE_OPAQUE_ARRAY(ssl, "md5_hash", 16, P_ND, data, 0);

      SSL_DECODE_OPAQUE_ARRAY(ssl, "sha_hash", 20, P_ND, data, 0);
      break;
    case 0x301:
      SSL_DECODE_OPAQUE_ARRAY(ssl, "verify_data", 12, P_ND, data, 0);
      P_(P_ND)
      LF;
      break;
  }

  ssl_process_handshake_finished(ssl, ssl->decoder, data);
  return 0;
}

static int decode_HandshakeType_KeyUpdate(ssl_obj *ssl,
                                          int dir,
                                          segment *seg,
                                          Data *data) {
  LF;
  return ssl_tls13_update_keying_material(ssl, ssl->decoder, dir);
}

decoder HandshakeType_decoder[] = {
    {0, "HelloRequest", decode_HandshakeType_HelloRequest},
    {1, "ClientHello", decode_HandshakeType_ClientHello},
    {2, "ServerHello", decode_HandshakeType_ServerHello},
    {3, "HelloVerifyRequest", 0},
    {4, "SessionTicket", decode_HandshakeType_SessionTicket},
    {5, "EndOfEarlyData", 0},
    {6, "HelloRetryRequest_RESERVED", 0},
    {8, "EncryptedExtensions", decode_HandshakeType_EncryptedExtensions},
    {9, "RequestConnectionId", 0},
    {10, "NewConnectionId", 0},
    {11, "Certificate", decode_HandshakeType_Certificate},
    {12, "ServerKeyExchange", decode_HandshakeType_ServerKeyExchange},
    {13, "CertificateRequest", decode_HandshakeType_CertificateRequest},
    {14, "ServerHelloDone", decode_HandshakeType_ServerHelloDone},
    {15, "CertificateVerify", decode_HandshakeType_CertificateVerify},
    {16, "ClientKeyExchange", decode_HandshakeType_ClientKeyExchange},
    {17, "ClientCertificateRequest", 0},
    {20, "Finished", decode_HandshakeType_Finished},
    {21, "CertificateURL", 0},
    {22, "CertificateStatus", 0},
    {23, "SupplementalData", 0},
    {24, "KeyUpdate", decode_HandshakeType_KeyUpdate},
    {25, "CompressedCertificate", 0},
    {26, "EKTKey", 0},
    {254, "message_hash", 0},
    {-1}};

decoder cipher_suite_decoder[] = {
    // https://www.iana.org/assignments/tls-parameters/tls-parameters.txt
    {0, "TLS_NULL_WITH_NULL_NULL", 0},
    {1, "TLS_RSA_WITH_NULL_MD5", 0},
    {2, "TLS_RSA_WITH_NULL_SHA", 0},
    {3, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0},
    {4, "TLS_RSA_WITH_RC4_128_MD5", 0},
    {5, "TLS_RSA_WITH_RC4_128_SHA", 0},
    {6, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", 0},
    {7, "TLS_RSA_WITH_IDEA_CBC_SHA", 0},
    {8, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", 0},
    {9, "TLS_RSA_WITH_DES_CBC_SHA", 0},
    {10, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {11, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA", 0},
    {12, "TLS_DH_DSS_WITH_DES_CBC_SHA", 0},
    {13, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA", 0},
    {14, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", 0},
    {15, "TLS_DH_RSA_WITH_DES_CBC_SHA", 0},
    {16, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {17, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", 0},
    {18, "TLS_DHE_DSS_WITH_DES_CBC_SHA", 0},
    {19, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", 0},
    {20, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", 0},
    {21, "TLS_DHE_RSA_WITH_DES_CBC_SHA", 0},
    {22, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {23, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", 0},
    {24, "TLS_DH_anon_WITH_RC4_128_MD5", 0},
    {25, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", 0},
    {26, "TLS_DH_anon_WITH_DES_CBC_SHA", 0},
    {27, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", 0},
    {30, "TLS_KRB5_WITH_DES_CBC_SHA", 0},
    {31, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA", 0},
    {32, "TLS_KRB5_WITH_RC4_128_SHA", 0},
    {33, "TLS_KRB5_WITH_IDEA_CBC_SHA", 0},
    {34, "TLS_KRB5_WITH_DES_CBC_MD5", 0},
    {35, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5", 0},
    {36, "TLS_KRB5_WITH_RC4_128_MD5", 0},
    {37, "TLS_KRB5_WITH_IDEA_CBC_MD5", 0},
    {38, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA", 0},
    {39, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA", 0},
    {40, "TLS_KRB5_EXPORT_WITH_RC4_40_SHA", 0},
    {41, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5", 0},
    {42, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5", 0},
    {43, "TLS_KRB5_EXPORT_WITH_RC4_40_MD5", 0},
    {44, "TLS_PSK_WITH_NULL_SHA", 0},
    {45, "TLS_DHE_PSK_WITH_NULL_SHA", 0},
    {46, "TLS_RSA_PSK_WITH_NULL_SHA", 0},
    {47, "TLS_RSA_WITH_AES_128_CBC_SHA", 0},
    {48, "TLS_DH_DSS_WITH_AES_128_CBC_SHA", 0},
    {49, "TLS_DH_RSA_WITH_AES_128_CBC_SHA", 0},
    {50, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", 0},
    {51, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0},
    {52, "TLS_DH_anon_WITH_AES_128_CBC_SHA", 0},
    {53, "TLS_RSA_WITH_AES_256_CBC_SHA", 0},
    {54, "TLS_DH_DSS_WITH_AES_256_CBC_SHA", 0},
    {55, "TLS_DH_RSA_WITH_AES_256_CBC_SHA", 0},
    {56, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", 0},
    {57, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", 0},
    {58, "TLS_DH_anon_WITH_AES_256_CBC_SHA", 0},
    {59, "TLS_RSA_WITH_NULL_SHA256", 0},
    {60, "TLS_RSA_WITH_AES_128_CBC_SHA256", 0},
    {61, "TLS_RSA_WITH_AES_256_CBC_SHA256", 0},
    {62, "TLS_DH_DSS_WITH_AES_128_CBC_SHA256", 0},
    {63, "TLS_DH_RSA_WITH_AES_128_CBC_SHA256", 0},
    {64, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", 0},
    {65, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", 0},
    {66, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA", 0},
    {67, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA", 0},
    {68, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", 0},
    {69, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", 0},
    {70, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", 0},
    {103, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0},
    {104, "TLS_DH_DSS_WITH_AES_256_CBC_SHA256", 0},
    {105, "TLS_DH_RSA_WITH_AES_256_CBC_SHA256", 0},
    {106, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", 0},
    {107, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", 0},
    {108, "TLS_DH_anon_WITH_AES_128_CBC_SHA256", 0},
    {109, "TLS_DH_anon_WITH_AES_256_CBC_SHA256", 0},
    {110, "TLS_ASCONAEAD128_ASCONHASH256", 0},
    {111, "TLS_ASCONAEAD128_SHA256", 0},
    {112, "TLS_AES_128_GCM_ASCONHASH256", 0},
    {113, "TLS_AES_128_CCM_ASCONHASH256", 0},
    {114, "TLS_BELT_CHE256_BELT_HASH", 0},
    {115, "TLS_BASH_PRG_AE2561_BASH256", 0},
    {132, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", 0},
    {133, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA", 0},
    {134, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA", 0},
    {135, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", 0},
    {136, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", 0},
    {137, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", 0},
    {138, "TLS_PSK_WITH_RC4_128_SHA", 0},
    {139, "TLS_PSK_WITH_3DES_EDE_CBC_SHA", 0},
    {140, "TLS_PSK_WITH_AES_128_CBC_SHA", 0},
    {141, "TLS_PSK_WITH_AES_256_CBC_SHA", 0},
    {142, "TLS_DHE_PSK_WITH_RC4_128_SHA", 0},
    {143, "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA", 0},
    {144, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA", 0},
    {145, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", 0},
    {146, "TLS_RSA_PSK_WITH_RC4_128_SHA", 0},
    {147, "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA", 0},
    {148, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA", 0},
    {149, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA", 0},
    {150, "TLS_RSA_WITH_SEED_CBC_SHA", 0},
    {151, "TLS_DH_DSS_WITH_SEED_CBC_SHA", 0},
    {152, "TLS_DH_RSA_WITH_SEED_CBC_SHA", 0},
    {153, "TLS_DHE_DSS_WITH_SEED_CBC_SHA", 0},
    {154, "TLS_DHE_RSA_WITH_SEED_CBC_SHA", 0},
    {155, "TLS_DH_anon_WITH_SEED_CBC_SHA", 0},
    {156, "TLS_RSA_WITH_AES_128_GCM_SHA256", 0},
    {157, "TLS_RSA_WITH_AES_256_GCM_SHA384", 0},
    {158, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0},
    {159, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", 0},
    {160, "TLS_DH_RSA_WITH_AES_128_GCM_SHA256", 0},
    {161, "TLS_DH_RSA_WITH_AES_256_GCM_SHA384", 0},
    {162, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", 0},
    {163, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", 0},
    {164, "TLS_DH_DSS_WITH_AES_128_GCM_SHA256", 0},
    {165, "TLS_DH_DSS_WITH_AES_256_GCM_SHA384", 0},
    {166, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", 0},
    {167, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", 0},
    {168, "TLS_PSK_WITH_AES_128_GCM_SHA256", 0},
    {169, "TLS_PSK_WITH_AES_256_GCM_SHA384", 0},
    {170, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", 0},
    {171, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", 0},
    {172, "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", 0},
    {173, "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", 0},
    {174, "TLS_PSK_WITH_AES_128_CBC_SHA256", 0},
    {175, "TLS_PSK_WITH_AES_256_CBC_SHA384", 0},
    {176, "TLS_PSK_WITH_NULL_SHA256", 0},
    {177, "TLS_PSK_WITH_NULL_SHA384", 0},
    {178, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", 0},
    {179, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", 0},
    {180, "TLS_DHE_PSK_WITH_NULL_SHA256", 0},
    {181, "TLS_DHE_PSK_WITH_NULL_SHA384", 0},
    {182, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", 0},
    {183, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", 0},
    {184, "TLS_RSA_PSK_WITH_NULL_SHA256", 0},
    {185, "TLS_RSA_PSK_WITH_NULL_SHA384", 0},
    {186, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {187, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {188, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {189, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {190, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {191, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {192, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {193, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {194, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {195, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {196, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {197, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", 0},
    {198, "TLS_SM4_GCM_SM3", 0},
    {199, "TLS_SM4_CCM_SM3", 0},
    {255, "TLS_EMPTY_RENEGOTIATION_INFO_SCSV", 0},
    {4865, "TLS_AES_128_GCM_SHA256", 0},
    {4866, "TLS_AES_256_GCM_SHA384", 0},
    {4867, "TLS_CHACHA20_POLY1305_SHA256", 0},
    {4868, "TLS_AES_128_CCM_SHA256", 0},
    {4869, "TLS_AES_128_CCM_8_SHA256", 0},
    {4870, "TLS_AEGIS_256_SHA512", 0},
    {4871, "TLS_AEGIS_128L_SHA256", 0},
    {22016, "TLS_FALLBACK_SCSV", 0},
    {49153, "TLS_ECDH_ECDSA_WITH_NULL_SHA", 0},
    {49154, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", 0},
    {49155, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", 0},
    {49156, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", 0},
    {49157, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", 0},
    {49158, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", 0},
    {49159, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0},
    {49160, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0},
    {49161, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0},
    {49162, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0},
    {49163, "TLS_ECDH_RSA_WITH_NULL_SHA", 0},
    {49164, "TLS_ECDH_RSA_WITH_RC4_128_SHA", 0},
    {49165, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {49166, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", 0},
    {49167, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", 0},
    {49168, "TLS_ECDHE_RSA_WITH_NULL_SHA", 0},
    {49169, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0},
    {49170, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {49171, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0},
    {49172, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0},
    {49173, "TLS_ECDH_anon_WITH_NULL_SHA", 0},
    {49174, "TLS_ECDH_anon_WITH_RC4_128_SHA", 0},
    {49175, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", 0},
    {49176, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", 0},
    {49177, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", 0},
    {49178, "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA", 0},
    {49179, "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {49180, "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA", 0},
    {49181, "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", 0},
    {49182, "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", 0},
    {49183, "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA", 0},
    {49184, "TLS_SRP_SHA_WITH_AES_256_CBC_SHA", 0},
    {49185, "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", 0},
    {49186, "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA", 0},
    {49187, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0},
    {49188, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", 0},
    {49189, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", 0},
    {49190, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384", 0},
    {49191, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0},
    {49192, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", 0},
    {49193, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", 0},
    {49194, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384", 0},
    {49195, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0},
    {49196, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0},
    {49197, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", 0},
    {49198, "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384", 0},
    {49199, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0},
    {49200, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0},
    {49201, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", 0},
    {49202, "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384", 0},
    {49203, "TLS_ECDHE_PSK_WITH_RC4_128_SHA", 0},
    {49204, "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA", 0},
    {49205, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", 0},
    {49206, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", 0},
    {49207, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", 0},
    {49208, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", 0},
    {49209, "TLS_ECDHE_PSK_WITH_NULL_SHA", 0},
    {49210, "TLS_ECDHE_PSK_WITH_NULL_SHA256", 0},
    {49211, "TLS_ECDHE_PSK_WITH_NULL_SHA384", 0},
    {49212, "TLS_RSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49213, "TLS_RSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49214, "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256", 0},
    {49215, "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384", 0},
    {49216, "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49217, "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49218, "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256", 0},
    {49219, "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384", 0},
    {49220, "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49221, "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49222, "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256", 0},
    {49223, "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384", 0},
    {49224, "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49225, "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49226, "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49227, "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49228, "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49229, "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49230, "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256", 0},
    {49231, "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384", 0},
    {49232, "TLS_RSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49233, "TLS_RSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49234, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49235, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49236, "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49237, "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49238, "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", 0},
    {49239, "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", 0},
    {49240, "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256", 0},
    {49241, "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384", 0},
    {49242, "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256", 0},
    {49243, "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384", 0},
    {49244, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49245, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49246, "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49247, "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49248, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49249, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49250, "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256", 0},
    {49251, "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384", 0},
    {49252, "TLS_PSK_WITH_ARIA_128_CBC_SHA256", 0},
    {49253, "TLS_PSK_WITH_ARIA_256_CBC_SHA384", 0},
    {49254, "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256", 0},
    {49255, "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384", 0},
    {49256, "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256", 0},
    {49257, "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384", 0},
    {49258, "TLS_PSK_WITH_ARIA_128_GCM_SHA256", 0},
    {49259, "TLS_PSK_WITH_ARIA_256_GCM_SHA384", 0},
    {49260, "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", 0},
    {49261, "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384", 0},
    {49262, "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256", 0},
    {49263, "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384", 0},
    {49264, "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256", 0},
    {49265, "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384", 0},
    {49266, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49267, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49268, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49269, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49270, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49271, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49272, "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49273, "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49274, "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49275, "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49276, "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49277, "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49278, "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49279, "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49280, "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49281, "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49282, "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49283, "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49284, "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49285, "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49286, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49287, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49288, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49289, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49290, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49291, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49292, "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49293, "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49294, "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49295, "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49296, "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49297, "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49298, "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256", 0},
    {49299, "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384", 0},
    {49300, "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49301, "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49302, "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49303, "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49304, "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49305, "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49306, "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", 0},
    {49307, "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", 0},
    {49308, "TLS_RSA_WITH_AES_128_CCM", 0},
    {49309, "TLS_RSA_WITH_AES_256_CCM", 0},
    {49310, "TLS_DHE_RSA_WITH_AES_128_CCM", 0},
    {49311, "TLS_DHE_RSA_WITH_AES_256_CCM", 0},
    {49312, "TLS_RSA_WITH_AES_128_CCM_8", 0},
    {49313, "TLS_RSA_WITH_AES_256_CCM_8", 0},
    {49314, "TLS_DHE_RSA_WITH_AES_128_CCM_8", 0},
    {49315, "TLS_DHE_RSA_WITH_AES_256_CCM_8", 0},
    {49316, "TLS_PSK_WITH_AES_128_CCM", 0},
    {49317, "TLS_PSK_WITH_AES_256_CCM", 0},
    {49318, "TLS_DHE_PSK_WITH_AES_128_CCM", 0},
    {49319, "TLS_DHE_PSK_WITH_AES_256_CCM", 0},
    {49320, "TLS_PSK_WITH_AES_128_CCM_8", 0},
    {49321, "TLS_PSK_WITH_AES_256_CCM_8", 0},
    {49322, "TLS_PSK_DHE_WITH_AES_128_CCM_8", 0},
    {49323, "TLS_PSK_DHE_WITH_AES_256_CCM_8", 0},
    {49324, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", 0},
    {49325, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", 0},
    {49326, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", 0},
    {49327, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", 0},
    {49328, "TLS_ECCPWD_WITH_AES_128_GCM_SHA256", 0},
    {49329, "TLS_ECCPWD_WITH_AES_256_GCM_SHA384", 0},
    {49330, "TLS_ECCPWD_WITH_AES_128_CCM_SHA256", 0},
    {49331, "TLS_ECCPWD_WITH_AES_256_CCM_SHA384", 0},
    {49332, "TLS_SHA256_SHA256", 0},
    {49333, "TLS_SHA384_SHA384", 0},
    {49408, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC", 0},
    {49409, "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC", 0},
    {49410, "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT", 0},
    {49411, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L", 0},
    {49412, "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L", 0},
    {49413, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S", 0},
    {49414, "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S", 0},
    {52392, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52393, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52394, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52395, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52396, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52397, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", 0},
    {52398, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", 0},
    {53249, "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256", 0},
    {53250, "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384", 0},
    {53251, "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256", 0},
    {53253, "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256", 0},
    // DRAFT-IETF-TLS-ECC
    {71, "TLS_ECDH_ECDSA_WITH_NULL_SHA", 0},
    {72, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", 0},
    {73, "TLS_ECDH_ECDSA_WITH_DES_CBC_SHA", 0},
    {74, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", 0},
    {75, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", 0},
    {76, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", 0},
    {75, "TLS_ECDH_ECDSA_EXPORT_WITH_RC4_40_SHA", 0},
    {76, "TLS_ECDH_ECDSA_EXPORT_WITH_RC4_56_SHA", 0},
    {77, "TLS_ECDH_RSA_WITH_NULL_SHA", 0},
    {78, "TLS_ECDH_RSA_WITH_RC4_128_SHA", 0},
    {79, "TLS_ECDH_RSA_WITH_DES_CBC_SHA", 0},
    {80, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", 0},
    {81, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", 0},
    {82, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", 0},
    {83, "TLS_ECDH_RSA_EXPORT_WITH_RC4_40_SHA", 0},
    {84, "TLS_ECDH_RSA_EXPORT_WITH_RC4_56_SHA", 0},
    {85, "TLS_ECDH_anon_NULL_WITH_SHA", 0},
    {86, "TLS_ECDH_anon_WITH_RC4_128_SHA", 0},
    {87, "TLS_ECDH_anon_WITH_DES_CBC_SHA", 0},
    {88, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", 0},
    {89, "TLS_ECDH_anon_EXPORT_WITH_DES40_CBC_SHA", 0},
    {90, "TLS_ECDH_anon_EXPORT_WITH_RC4_40_SHA", 0},
    // DRAFT-IETF-TLS-56-BIT-CIPHERSUITES
    {96, "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5", 0},
    {97, "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5", 0},
    {98, "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", 0},
    {99, "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA", 0},
    {100, "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", 0},
    {101, "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA", 0},
    {102, "TLS_DHE_DSS_WITH_RC4_128_SHA", 0},
    // FIPS SSL (Netscape)
    {65278, "SSL_RSA_FIPS_WITH_DES_CBC_SHA", 0},
    {65279, "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", 0},
    // SSL 2.0
    {65664, "SSL2_RC4_128_WITH_MD5", 0},
    {131200, "SSL2_RC4_128_EXPORT40_WITH_MD5", 0},
    {196736, "SSL2_RC2_CBC_128_CBC_WITH_MD5", 0},
    {262272, "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5", 0},
    {327808, "SSL2_IDEA_128_CBC_WITH_MD5", 0},
    {393280, "SSL2_DES_64_CBC_WITH_MD5", 0},
    {393536, "SSL2_DES_64_CBC_WITH_SHA", 0},
    {458944, "SSL2_DES_192_EDE3_CBC_WITH_MD5", 0},
    {459200, "SSL2_DES_192_EDE3_CBC_WITH_SHA", 0},
    {524416, "SSL2_RC4_64_WITH_MD5", 0},
    {2570, "GREASE 0x0A0A", 0},
    {6682, "GREASE 0x1A1A", 0},
    {10794, "GREASE 0x2A2A", 0},
    {14906, "GREASE 0x3A3A", 0},
    {19018, "GREASE 0x4A4A", 0},
    {23130, "GREASE 0x5A5A", 0},
    {27242, "GREASE 0x6A6A", 0},
    {31354, "GREASE 0x7A7A", 0},
    {35466, "GREASE 0x8A8A", 0},
    {39578, "GREASE 0x9A9A", 0},
    {43690, "GREASE 0xAAAA", 0},
    {47802, "GREASE 0xBABA", 0},
    {51914, "GREASE 0xCACA", 0},
    {56026, "GREASE 0xDADA", 0},
    {60138, "GREASE 0xEAEA", 0},
    {64250, "GREASE 0xFAFA", 0},
    {-1}};

static int decode_AlertLevel_warning(ssl_obj *ssl,
                                     int dir,
                                     segment *seg,
                                     Data *data) {
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "alert_level",
                         json_object_new_string("warning"));
  return 0;
}
static int decode_AlertLevel_fatal(ssl_obj *ssl,
                                   int dir,
                                   segment *seg,
                                   Data *data) {
  struct json_object *jobj;
  jobj = ssl->cur_json_st;
  json_object_object_add(jobj, "alert_level", json_object_new_string("fatal"));
  return 0;
}
decoder AlertLevel_decoder[] = {{1, "warning", decode_AlertLevel_warning},
                                {2, "fatal", decode_AlertLevel_fatal},
                                {-1}};

static int decode_AlertDescription_close_notify(ssl_obj *ssl,
                                                int dir,
                                                segment *seg,
                                                Data *data) {
  return 0;
}
static int decode_AlertDescription_unexpected_message(ssl_obj *ssl,
                                                      int dir,
                                                      segment *seg,
                                                      Data *data) {
  return 0;
}
static int decode_AlertDescription_bad_record_mac(ssl_obj *ssl,
                                                  int dir,
                                                  segment *seg,
                                                  Data *data) {
  return 0;
}
static int decode_AlertDescription_decryption_failed(ssl_obj *ssl,
                                                     int dir,
                                                     segment *seg,
                                                     Data *data) {
  return 0;
}
static int decode_AlertDescription_record_overflow(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  return 0;
}
static int decode_AlertDescription_decompression_failure(ssl_obj *ssl,
                                                         int dir,
                                                         segment *seg,
                                                         Data *data) {
  return 0;
}
static int decode_AlertDescription_handshake_failure(ssl_obj *ssl,
                                                     int dir,
                                                     segment *seg,
                                                     Data *data) {
  return 0;
}
static int decode_AlertDescription_bad_certificate(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  return 0;
}
static int decode_AlertDescription_unsupported_certificate(ssl_obj *ssl,
                                                           int dir,
                                                           segment *seg,
                                                           Data *data) {
  return 0;
}
static int decode_AlertDescription_certificate_revoked(ssl_obj *ssl,
                                                       int dir,
                                                       segment *seg,
                                                       Data *data) {
  return 0;
}
static int decode_AlertDescription_certificate_expired(ssl_obj *ssl,
                                                       int dir,
                                                       segment *seg,
                                                       Data *data) {
  return 0;
}
static int decode_AlertDescription_certificate_unknown(ssl_obj *ssl,
                                                       int dir,
                                                       segment *seg,
                                                       Data *data) {
  return 0;
}
static int decode_AlertDescription_illegal_parameter(ssl_obj *ssl,
                                                     int dir,
                                                     segment *seg,
                                                     Data *data) {
  return 0;
}
static int decode_AlertDescription_unknown_ca(ssl_obj *ssl,
                                              int dir,
                                              segment *seg,
                                              Data *data) {
  return 0;
}
static int decode_AlertDescription_access_denied(ssl_obj *ssl,
                                                 int dir,
                                                 segment *seg,
                                                 Data *data) {
  return 0;
}
static int decode_AlertDescription_decode_error(ssl_obj *ssl,
                                                int dir,
                                                segment *seg,
                                                Data *data) {
  return 0;
}
static int decode_AlertDescription_decrypt_error(ssl_obj *ssl,
                                                 int dir,
                                                 segment *seg,
                                                 Data *data) {
  return 0;
}
static int decode_AlertDescription_export_restriction(ssl_obj *ssl,
                                                      int dir,
                                                      segment *seg,
                                                      Data *data) {
  return 0;
}
static int decode_AlertDescription_protocol_version(ssl_obj *ssl,
                                                    int dir,
                                                    segment *seg,
                                                    Data *data) {
  return 0;
}
static int decode_AlertDescription_insufficient_security(ssl_obj *ssl,
                                                         int dir,
                                                         segment *seg,
                                                         Data *data) {
  return 0;
}
static int decode_AlertDescription_internal_error(ssl_obj *ssl,
                                                  int dir,
                                                  segment *seg,
                                                  Data *data) {
  return 0;
}
static int decode_AlertDescription_user_canceled(ssl_obj *ssl,
                                                 int dir,
                                                 segment *seg,
                                                 Data *data) {
  return 0;
}
static int decode_AlertDescription_no_renegotiation(ssl_obj *ssl,
                                                    int dir,
                                                    segment *seg,
                                                    Data *data) {
  return 0;
}
decoder AlertDescription_decoder[] = {
    {0, "close_notify", decode_AlertDescription_close_notify},
    {10, "unexpected_message", decode_AlertDescription_unexpected_message},
    {20, "bad_record_mac", decode_AlertDescription_bad_record_mac},
    {21, "decryption_failed", decode_AlertDescription_decryption_failed},
    {22, "record_overflow", decode_AlertDescription_record_overflow},
    {30, "decompression_failure",
     decode_AlertDescription_decompression_failure},
    {40, "handshake_failure", decode_AlertDescription_handshake_failure},
    {41, "no_certificate_RESERVED", 0},
    {42, "bad_certificate", decode_AlertDescription_bad_certificate},
    {43, "unsupported_certificate",
     decode_AlertDescription_unsupported_certificate},
    {44, "certificate_revoked", decode_AlertDescription_certificate_revoked},
    {45, "certificate_expired", decode_AlertDescription_certificate_expired},
    {46, "certificate_unknown", decode_AlertDescription_certificate_unknown},
    {47, "illegal_parameter", decode_AlertDescription_illegal_parameter},
    {48, "unknown_ca", decode_AlertDescription_unknown_ca},
    {49, "access_denied", decode_AlertDescription_access_denied},
    {50, "decode_error", decode_AlertDescription_decode_error},
    {51, "decrypt_error", decode_AlertDescription_decrypt_error},
    {52, "too_many_cids_requested", 0},
    {60, "export_restriction", decode_AlertDescription_export_restriction},
    {70, "protocol_version", decode_AlertDescription_protocol_version},
    {71, "insufficient_security",
     decode_AlertDescription_insufficient_security},
    {80, "internal_error", decode_AlertDescription_internal_error},
    {86, "inappropriate_fallback", 0},
    {90, "user_canceled", decode_AlertDescription_user_canceled},
    {100, "no_renegotiation", decode_AlertDescription_no_renegotiation},
    {109, "missing_extension", 0},
    {110, "unsupported_extension", 0},
    {111, "certificate_unobtainable_RESERVED", 0},
    {112, "unrecognized_name", 0},
    {113, "bad_certificate_status_response", 0},
    {114, "bad_certificate_hash_value_RESERVED", 0},
    {115, "unknown_psk_identity", 0},
    {116, "certificate_required", 0},
    {117, "general_error", 0},
    {120, "no_application_protocol", 0},
    {121, "ech_required", 0},
    {-1}};

decoder compression_method_decoder[] = {{0, "NULL", 0}, {-1}};

static int decode_client_certificate_type_rsa_sign(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  return 0;
}
static int decode_client_certificate_type_dss_sign(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  return 0;
}
static int decode_client_certificate_type_rsa_fixed_dh(ssl_obj *ssl,
                                                       int dir,
                                                       segment *seg,
                                                       Data *data) {
  return 0;
}
static int decode_client_certificate_type_dss_fixed_dh(ssl_obj *ssl,
                                                       int dir,
                                                       segment *seg,
                                                       Data *data) {
  return 0;
}
decoder client_certificate_type_decoder[] = {
    {1, "rsa_sign", decode_client_certificate_type_rsa_sign},
    {2, "dss_sign", decode_client_certificate_type_dss_sign},
    {3, "rsa_fixed_dh", decode_client_certificate_type_rsa_fixed_dh},
    {4, "dss_fixed_dh", decode_client_certificate_type_dss_fixed_dh},
    {5, "rsa_ephemeral_dh_RESERVED", 0},
    {6, "dss_ephemeral_dh_RESERVED", 0},
    {20, "fortezza_dms_RESERVED", 0},
    {64, "ecdsa_sign", 0},
    {65, "rsa_fixed_ecdh", 0},
    {66, "ecdsa_fixed_ecdh", 0},
    {67, "gost_sign256", 0},
    {68, "gost_sign512", 0},
    {-1}};

static int decode_extension_server_name(ssl_obj *ssl,
                                        int dir,
                                        segment *seg,
                                        Data *data) {
  UINT4 t, l;
  int r, p;

  extern decoder server_name_type_decoder[];

  SSL_DECODE_UINT16(ssl, "extension length", 0, data, &l);

  if(dir == DIR_I2R) {
    SSL_DECODE_UINT16(ssl, "server name list length", 0, data, &l);
    LF;
    while(l) {
      p = data->len;
      SSL_DECODE_UINT8(ssl, "server name type", 0, data, &t);

      if(ssl_decode_switch(ssl, server_name_type_decoder, t, dir, seg, data) ==
         R_NOT_FOUND) {
        decode_server_name(ssl, dir, seg, data);
        P_(P_RH) {
          explain(ssl, "Server Name type: %u not yet implemented in ssldump\n",
                  t);
        }
        continue;
      }
      l -= (p - data->len);
    }
  } else {
    if(l > data->len) {
      fprintf(stderr,
              "Error: short server_name extension: expected %u got %u\n", l,
              data->len);
      ERETURN(R_EOD);
    }
    data->len -= l;
    data->data += l;
  }
  return 0;
}
static int decode_extension_encrypt_then_mac(ssl_obj *ssl,
                                             int dir,
                                             segment *seg,
                                             Data *data) {
  int r, *etm;
  UINT4 l;

  etm = &ssl->extensions->encrypt_then_mac;

  SSL_DECODE_UINT16(ssl, "extension length", 0, data, &l);
  if(l > data->len) {
    fprintf(stderr,
            "Error: short encrypt_then_mac extension: expected %u got %u\n", l,
            data->len);
    ERETURN(R_EOD);
  }
  data->len -= l;
  data->data += l;

  dir == DIR_I2R ? *etm = 1 : ++*etm;
  return 0;
}
static int decode_extension_extended_master_secret(ssl_obj *ssl,
                                                   int dir,
                                                   segment *seg,
                                                   Data *data) {
  int r, *ems;
  UINT4 l;

  ems = &ssl->extensions->extended_master_secret;

  SSL_DECODE_UINT16(ssl, "extension length", 0, data, &l);
  if(l > data->len) {
    fprintf(
        stderr,
        "Error: short extended_master_secret extension: expected %u got %u\n",
        l, data->len);
    ERETURN(R_EOD);
  }
  data->len -= l;
  data->data += l;

  dir == DIR_I2R ? *ems = 1 : ++*ems;
  return 0;
}
static int decode_extension(ssl_obj *ssl, int dir, segment *seg, Data *data) {
  int r;
  UINT4 l;
  SSL_DECODE_UINT16(ssl, "extension length", 0, data, &l);
  if(l > data->len) {
    fprintf(stderr, "Error: short extension data: expected %u got %u\n", l,
            data->len);
    ERETURN(R_EOD);
  }
  data->len -= l;
  data->data += l;
  return 0;
}

decoder supported_groups_decoder[] = {
    {0x0001, "sect163k1", 0},
    {0x0002, "sect163r1", 0},
    {0x0003, "sect163r2", 0},
    {0x0004, "sect193r1", 0},
    {0x0005, "sect193r2", 0},
    {0x0006, "sect233k1", 0},
    {0x0007, "sect233r1", 0},
    {0x0008, "sect239k1", 0},
    {0x0009, "sect283k1", 0},
    {0x000a, "sect283r1", 0},
    {0x000b, "sect409k1", 0},
    {0x000c, "sect409r1", 0},
    {0x000d, "sect571k1", 0},
    {0x000e, "sect571r1", 0},
    {0x000f, "secp160k1", 0},
    {0x0010, "secp160r1", 0},
    {0x0011, "secp160r2", 0},
    {0x0012, "secp192k1", 0},
    {0x0013, "secp192r1", 0},
    {0x0014, "secp224k1", 0},
    {0x0015, "secp224r1", 0},
    {0x0016, "secp256k1", 0},
    {0x0017, "secp256r1", 0},
    {0x0018, "secp384r1", 0},
    {0x0019, "secp521r1", 0},
    {0x001a, "brainpoolP256r1", 0},
    {0x001b, "brainpoolP384r1", 0},
    {0x001c, "brainpoolP512r1", 0},
    {0x001d, "x25519", 0},
    {0x001e, "x448", 0},
    {0x001f, "brainpoolP256r1tls13", 0},
    {0x0020, "brainpoolP384r1tls13", 0},
    {0x0021, "brainpoolP512r1tls13", 0},
    {0x0022, "GC256A", 0},
    {0x0023, "GC256B", 0},
    {0x0024, "GC256C", 0},
    {0x0025, "GC256D", 0},
    {0x0026, "GC512A", 0},
    {0x0027, "GC512B", 0},
    {0x0028, "GC512C", 0},
    {0x0029, "curveSM2", 0},
    {0x002a, "bign-curve256v1", 0},
    {0x002b, "bign-curve384v1", 0},
    {0x002c, "bign-curve512v1", 0},
    {0x0100, "ffdhe2048", 0},
    {0x0101, "ffdhe3072", 0},
    {0x0102, "ffdhe4096", 0},
    {0x0103, "ffdhe6144", 0},
    {0x0104, "ffdhe8192", 0},
    {0x0200, "MLKEM512", 0},
    {0x0201, "MLKEM768", 0},
    {0x0202, "MLKEM1024", 0},
    {0x11e9, "SecP256r1MLKEM512", 0},
    {0x11ea, "MLKEM512X25519", 0},
    {0x11eb, "SecP256r1MLKEM768", 0},
    {0x11ec, "X25519MLKEM768", 0},
    {0x11ed, "SecP384r1MLKEM1024", 0},
    {0x11ee, "curveSM2MLKEM768", 0},
    {0x11ef, "MLKEM1024X448", 0},
    {0x6399, "X25519Kyber768Draft00", 0},
    {0x639a, "SecP256r1Kyber768Draft00", 0},
    {0xff01, "arbitrary_explicit_prime_curves", 0},
    {0xff02, "arbitrary_explicit_char2_curves", 0},
    {-1}};

/* Consume the complete extension before interpreting its parameter list. */
static int decode_parameter_vector(ssl_obj *ssl, Data *data, const char *label,
                                   decoder *table, int width, char **ja3) {
  Data extension, values;
  struct json_object *list;
  char *fingerprint = NULL;
  size_t offset = 0;
  size_t capacity = 0;
  UINT4 id;
  int r;

  SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, -65535, 0, data, &extension);
  SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, width == 1 ? -255 : -65535, 0,
                          &extension, &values);
  if(extension.len || !values.len || values.len % width)
    return R_BAD_DATA;

  if(ja3) {
    /* At most five decimal digits and one separator per ID. */
    capacity = (values.len / width) * 6 + 1;
    fingerprint = calloc(capacity, 1);
    if(!fingerprint)
      return R_NO_MEMORY;
  }

  list = json_object_new_array();
  json_object_object_add(ssl->cur_json_st, label, list);
  LF;
  while(values.len) {
    r = ssl_decode_uintX(ssl, NULL, width, 0, &values, &id);
    if(r) {
      free(fingerprint);
      return r;
    }
    add_tls_parameter(ssl, list, label, table, id);
    if(fingerprint) {
      size_t remaining = capacity - offset;
      int written = snprintf(fingerprint + offset, remaining, "%s%u",
                             offset ? "-" : "", id);
      if(written < 0 || (size_t)written >= remaining) {
        free(fingerprint);
        return R_INTERNAL;
      }
      offset += (size_t)written;
    }
  }

  if(ja3) {
    free(*ja3);
    *ja3 = fingerprint;
  }
  return 0;
}

static int decode_extension_supported_groups(ssl_obj *ssl,
                                             int dir,
                                             segment *seg,
                                             Data *data) {
  return decode_parameter_vector(ssl, data, "supported_groups",
                                 supported_groups_decoder, 2,
                                 dir == DIR_I2R ? &ssl->cur_ja3_ec_str : NULL);
}

static decoder ec_point_formats_decoder[] = {
    {0, "uncompressed", 0},
    {1, "ansiX962_compressed_prime", 0},
    {2, "ansiX962_compressed_char2", 0},
    {-1}};

static int decode_extension_ec_point_formats(ssl_obj *ssl,
                                             int dir,
                                             segment *seg,
                                             Data *data) {
  return decode_parameter_vector(ssl, data, "ec_point_formats",
                                 ec_point_formats_decoder, 1,
                                 dir == DIR_I2R ? &ssl->cur_ja3_ecp_str : NULL);
}

static int decode_extension_supported_versions(ssl_obj *ssl,
                                               int dir,
                                               segment *seg,
                                               Data *data) {
  int r;
  UINT4 len, version;
  SSL_DECODE_UINT16(ssl, "extensions length", 0, data, &len);
  LF;
  if(dir == DIR_I2R)
    SSL_DECODE_UINT8(ssl, "supported versions length", 0, data,
                     &len);  // client sends extension<..>
  while(len) {
    SSL_DECODE_UINT16(ssl, "supported version", 0, data, &version);
    explain(ssl, "version: %u.%u", (version >> 8) & 0xff, version & 0xff);
    len -= 2;
    if(len)
      printf("\n");
  }
  if(dir == DIR_R2I)
    ssl->version = version;  // Server sets the tls version
  return 0;
}

static decoder tls13_certificate_types[] = {
    {0, "X509", 0},
    {1, "OpenPGP_RESERVED", 0},
    {2, "Raw Public Key", 0},
    {3, "1609Dot2", 0},
    {4, "C509 Certificate", 0},
    {-1}};

static int decode_certificate_type(ssl_obj *ssl, int dir, Data *data,
                                   const char *label, int *selected) {
  int r;
  Data extension;
  UINT4 id;
  struct json_object *list;

  if(dir == DIR_I2R)
    return decode_parameter_vector(ssl, data, label, tls13_certificate_types,
                                   1, NULL);

  SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, -65535, 0, data, &extension);
  if(extension.len != 1)
    return R_BAD_DATA;
  SSL_DECODE_UINT8(ssl, NULL, 0, &extension, &id);
  *selected = id;
  list = json_object_new_array();
  json_object_object_add(ssl->cur_json_st, label, list);
  LF;
  add_tls_parameter(ssl, list, label, tls13_certificate_types, id);
  return 0;
}

static int decode_extension_client_certificate_type(ssl_obj *ssl,
                                                    int dir,
                                                    segment *seg,
                                                    Data *data) {
  return decode_certificate_type(ssl, dir, data, "client_certificate_type",
                                 &ssl->extensions->client_certificate_type);
}

static int decode_extension_server_certificate_type(ssl_obj *ssl,
                                                    int dir,
                                                    segment *seg,
                                                    Data *data) {
  return decode_certificate_type(ssl, dir, data, "server_certificate_type",
                                 &ssl->extensions->server_certificate_type);
}

static decoder psk_mode_decoder[] = {
    {0, "psk_ke", 0},
    {1, "psk_dhe_ke", 0},
    {-1}};

static int decode_extension_psk_modes(ssl_obj *ssl, int dir, segment *seg,
                                      Data *data) {
  return decode_parameter_vector(ssl, data, "psk_key_exchange_modes",
                                 psk_mode_decoder, 1, NULL);
}

static int decode_extension_signature_algorithms(ssl_obj *ssl, int dir,
                                                 segment *seg, Data *data) {
  return decode_parameter_vector(ssl, data, "signature_algorithms",
                                 signature_scheme_decoder, 2, NULL);
}

static int decode_extension_signature_algorithms_cert(ssl_obj *ssl, int dir,
                                                      segment *seg, Data *data) {
  return decode_parameter_vector(ssl, data, "signature_algorithms_cert",
                                 signature_scheme_decoder, 2, NULL);
}

static int decode_extension_key_share(ssl_obj *ssl, int dir, segment *seg,
                                      Data *data) {
  int r;
  UINT4 group;
  Data extension, shares;
  struct json_object *list;

  SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, -65535, 0, data, &extension);
  shares = extension;
  if(dir == DIR_I2R) {
    SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, -65535, 0, &extension, &shares);
    if(extension.len)
      return R_BAD_DATA;
  }

  list = json_object_new_array();
  json_object_object_add(ssl->cur_json_st, "key_share_groups", list);
  LF;

  /* A server's two-byte key_share is the group requested by HelloRetryRequest. */
  if(dir == DIR_R2I && shares.len == 2) {
    SSL_DECODE_UINT16(ssl, NULL, 0, &shares, &group);
    add_tls_parameter(ssl, list, "key_share group", supported_groups_decoder,
                      group);
    return 0;
  }

  while(shares.len) {
    Data key_exchange;

    SSL_DECODE_UINT16(ssl, NULL, 0, &shares, &group);
    SSL_DECODE_OPAQUE_ARRAY(ssl, NULL, -65535, 0, &shares, &key_exchange);
    if(!key_exchange.len || (dir == DIR_R2I && shares.len))
      return R_BAD_DATA;
    add_tls_parameter(ssl, list, "key_share group", supported_groups_decoder,
                      group);
  }
  return 0;
}

decoder extension_decoder[] = {
    {
        0,
        "server_name",
        decode_extension_server_name,
    },
    {1, "max_fragment_length", decode_extension},
    {2, "client_certificate_url", decode_extension},
    {3, "trusted_ca_keys", decode_extension},
    {4, "truncated_hmac", decode_extension},
    {5, "status_request", decode_extension},
    {6, "user_mapping", decode_extension},
    {7, "client_authz", decode_extension},
    {8, "server_authz", decode_extension},
    {9, "cert_type", decode_extension},
    {10, "supported_groups", decode_extension_supported_groups},
    {11, "ec_point_formats", decode_extension_ec_point_formats},
    {12, "srp", decode_extension},
    {13, "signature_algorithms", decode_extension_signature_algorithms},
    {14, "use_srtp", decode_extension},
    {15, "heartbeat", decode_extension},
    {16, "application_layer_protocol_negotiation", decode_extension},
    {17, "status_request_v2", decode_extension},
    {18, "signed_certificate_timestamp", decode_extension},
    {19, "client_certificate_type", decode_extension_client_certificate_type},
    {20, "server_certificate_type", decode_extension_server_certificate_type},
    {21, "padding", decode_extension},
    {22, "encrypt_then_mac", decode_extension_encrypt_then_mac},
    {23, "extended_main_secret", decode_extension_extended_master_secret},
    {24, "token_binding", decode_extension},
    {25, "cached_info", decode_extension},
    {26, "tls_lts", decode_extension},
    {27, "compress_certificate", decode_extension},
    {28, "record_size_limit", decode_extension},
    {29, "pwd_protect", decode_extension},
    {30, "pwd_clear", decode_extension},
    {31, "password_salt", decode_extension},
    {32, "ticket_pinning", decode_extension},
    {33, "tls_cert_with_extern_psk", decode_extension},
    {34, "delegated_credential", decode_extension},
    {35, "session_ticket", decode_extension},
    {36, "TLMSP", decode_extension},
    {37, "TLMSP_proxying", decode_extension},
    {38, "TLMSP_delegate", decode_extension},
    {39, "supported_ekt_ciphers", decode_extension},
    {41, "pre_shared_key", decode_extension},
    {42, "early_data", decode_extension},
    {43, "supported_versions", decode_extension_supported_versions},
    {44, "cookie", decode_extension},
    {45, "psk_key_exchange_modes", decode_extension_psk_modes},
    {47, "certificate_authorities", decode_extension},
    {48, "oid_filters", decode_extension},
    {49, "post_handshake_auth", decode_extension},
    {50, "signature_algorithms_cert", decode_extension_signature_algorithms_cert},
    {51, "key_share", decode_extension_key_share},
    {52, "transparency_info", decode_extension},
    {53, "connection_id (deprecated)", decode_extension},
    {54, "connection_id", decode_extension},
    {55, "external_id_hash", decode_extension},
    {56, "external_session_id", decode_extension},
    {57, "quic_transport_parameters", decode_extension},
    {58, "ticket_request", decode_extension},
    {59, "dnssec_chain", decode_extension},
    {60, "sequence_number_encryption_algorithms", decode_extension},
    {61, "rrc", decode_extension},
    {62, "tls_flags", decode_extension},
    {63, "dane_clientid", decode_extension},
    {13172, "next_protocol_negotiation", decode_extension},
    {51764, "trust_anchors", decode_extension}, /* Temporary IANA assignment */
    {64768, "ech_outer_extensions", decode_extension},
    {0xfe0d, "encrypted_client_hello", decode_extension},
    {0xff01, "renegotiation_info", decode_extension},
    {-1}};

static int decode_server_name_type_host_name(ssl_obj *ssl,
                                             int dir,
                                             segment *seg,
                                             Data *data) {
  int r;
  UINT4 l;
  SSL_DECODE_UINT16(ssl, "server name length", 0, data, &l);
  if(l > data->len) {
    fprintf(stderr, "Error: short server name: expected %u got %u\n", l,
            data->len);
    ERETURN(R_EOD);
  }
  if(!(NET_print_flags & NET_PRINT_JSON))
    printf(": %.*s", l, data->data);

  /* Possibly use data->data to set/modify ssl->server_name */
  if(l != 0) {
    char *server_name;
    server_name = calloc(l + 1, sizeof(char));
    if(server_name != NULL) {
      if(ssl->server_name)
        free(ssl->server_name);
      memcpy(server_name, data->data, l);
      ssl->server_name = server_name;
    }
  }

  data->len -= l;
  data->data += l;
  return 0;
}
static int decode_server_name(ssl_obj *ssl, int dir, segment *seg, Data *data) {
  int r;
  UINT4 l;
  SSL_DECODE_UINT16(ssl, "server name length", 0, data, &l);
  if(l > data->len) {
    fprintf(stderr, "Error: short server name: expected %u got %u\n", l,
            data->len);
    ERETURN(R_EOD);
  }
  data->len -= l;
  data->data += l;
  return 0;
}

decoder server_name_type_decoder[] = {
    {0, "host_name", decode_server_name_type_host_name},
    {-1}};
