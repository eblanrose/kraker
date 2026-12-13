#ifndef KRAKER_H
#define KRAKER_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <regex.h>
#include <pthread.h>
#include "yyjson.h"

#define KRAKER_VERSION "2.0.0"


typedef struct {
    char *html;
    char *css;
    char *js;
    char *json;
    int is_json;
    int status_code;
} KrakerPage;

typedef struct TemplateContext {
    char *key;
    char *value;
    struct TemplateContext *next;
} TemplateContext;

typedef struct HTTPConnection HTTPConnection;

typedef struct {
    void *connection;
    char *method;
    char *url;
    char *query_string;
    yyjson_doc *json_body;
    TemplateContext *params;
} KrakerRequest;

typedef struct {
    int status_code;
    char *content_type;
    char *body;
    size_t body_len;      /* binary-safe length of body */
    yyjson_doc *json_doc;
    char *extra_headers;  /* optional, newline separated */
} KrakerResponse;

typedef KrakerResponse* (*RouteHandler)(KrakerRequest *req);


const char* kraker_get_post_body(void *connection);
size_t kraker_get_post_body_len(void *connection);

/* Request introspection (valid for the lifetime of the request). */
const char* kraker_get_header(void *connection, const char *name);
const char* kraker_get_query(void *connection);
const char* kraker_get_path(void *connection);


KrakerPage* kraker_init(void);
void kraker_free(KrakerPage *page);
char* kraker_render(KrakerPage *page);


void kraker_html_add(KrakerPage *page, const char *tag, const char *content);
void kraker_html_add_attr(KrakerPage *page, const char *tag, const char *attr, 
                          const char *value, const char *content);
void kraker_html_open(KrakerPage *page, const char *tag);
void kraker_html_close(KrakerPage *page, const char *tag);
void kraker_html_raw(KrakerPage *page, const char *html);


void kraker_css_style(KrakerPage *page, const char *selector, 
                      const char *property, const char *value);
void kraker_css_raw(KrakerPage *page, const char *css);


void kraker_js_code(KrakerPage *page, const char *code);
void kraker_js_raw(KrakerPage *page, const char *js);


void kraker_json_set(KrakerPage *page, yyjson_doc *doc);
void kraker_json_string(KrakerPage *page, const char *json_string);
char* kraker_json_get_string(KrakerRequest *req, const char *key);
int kraker_json_get_int(KrakerRequest *req, const char *key);
double kraker_json_get_double(KrakerRequest *req, const char *key);
yyjson_doc* kraker_json_create_doc(KrakerPage *page);


void kraker_template_register(const char *name, const char *content);
void kraker_template_render(KrakerPage *page, const char *name, 
                            TemplateContext *context);
TemplateContext* kraker_template_context_add(TemplateContext *ctx, 
                                             const char *key, 
                                             const char *value);
void kraker_template_context_free(TemplateContext *ctx);


void kraker_route(const char *method, const char *pattern, RouteHandler handler);
KrakerResponse* kraker_handle_request(const char *method, const char *url, 
                                       void *connection);
void kraker_free_routes(void);


KrakerResponse* kraker_response_html(int status, const char *html);
KrakerResponse* kraker_response_json(int status, yyjson_doc *doc);
KrakerResponse* kraker_response_text(int status, const char *text);
KrakerResponse* kraker_response_error(int status, const char *message);
KrakerResponse* kraker_response_raw(int status, const char *content_type,
                                    const void *data, size_t len);
void kraker_response_add_header(KrakerResponse *resp, const char *name,
                                const char *value);
void kraker_response_free(KrakerResponse *resp);


int kraker_start_server(int port);
int kraker_start_tls_server(int port);
void kraker_stop_server(void);

#endif
