#ifndef SSLDUMP_FAN_H
#define SSLDUMP_FAN_H

#include <openssl/x509.h>

void fan_tls_hello(ssl_obj *ssl, Data hello, int server);
void fan_x509_certificate(ssl_obj *ssl, struct json_object *output,
                          X509 *certificate, unsigned index, int serial_len);

#endif
