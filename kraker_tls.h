#ifndef KRAKER_TLS_H
#define KRAKER_TLS_H


#include <stddef.h>
#include "ssl.h"

int kraker_tls_load(const char *cert_path, const char *key_path);

void kraker_tls_unload(void);

int kraker_tls_ready(void);

int kraker_tls_accept(int fd, assl_ssl **out);

int kraker_tls_recv(assl_ssl *ssl, int fd, void *buf, size_t len);
int kraker_tls_send(assl_ssl *ssl, int fd, const void *buf, size_t len);

void kraker_tls_close(assl_ssl *ssl, int fd);

#endif /* KRAKER_TLS_H */
