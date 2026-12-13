#include "kraker.h"
#include "kraker_tls.h"
#include <stdlib.h>
#include <string.h>
#include <regex.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <signal.h>


typedef struct Template {
    char *name;
    char *content;
    struct Template *next;
} Template;

typedef struct Route {
    char *method;
    char *pattern;
    regex_t regex;
    RouteHandler handler;
    struct Route *next;
} Route;

struct HTTPConnection {
    int sockfd;
    int use_tls;
    assl_ssl *ssl;
    char *request;
    size_t request_len;
    char method[16];
    char uri[1024];
    char version[16];
    char *headers;
    char *headers_end;
    char *query;
    char *body;
    char *body_alloc;      /* the decoded body when it was chunked */
    size_t body_len;
    struct sockaddr_in client_addr;
};

static Template *templates = NULL;
static Route *routes = NULL;

static const char* find_header(char *headers, char *block_end,
                               const char *name);

typedef struct {
    int port;
    int fd;
    int tls;
    pthread_t thread;
} ServerListener;

static struct {
    int running;
    unsigned long requests_served;
    unsigned long bytes_transferred;
} server = {0};

static ServerListener http_listener = {0, -1, 0, 0};
static ServerListener tls_listener = {0, -1, 1, 0};

static ssize_t conn_read(HTTPConnection *conn, void *buf, size_t len) {
    if (conn->use_tls)
        return kraker_tls_recv(conn->ssl, conn->sockfd, buf, len);
    return recv(conn->sockfd, buf, len, 0);
}

static ssize_t conn_write(HTTPConnection *conn, const void *buf, size_t len) {
    if (conn->use_tls)
        return kraker_tls_send(conn->ssl, conn->sockfd, buf, len);
    return send(conn->sockfd, buf, len, 0);
}

/* Write the whole buffer, coping with partial writes. */
static int conn_write_all(HTTPConnection *conn, const void *buf, size_t len) {
    const char *p = (const char *)buf;
    size_t left = len;

    while (left > 0) {
        ssize_t n = conn_write(conn, p, left);
        if (n <= 0) return -1;
        p += n;
        left -= (size_t)n;
    }

    return 0;
}


const char* kraker_get_post_body(void *connection) {
    if (!connection) return NULL;
    HTTPConnection *conn = (HTTPConnection*)connection;
    return conn->body;
}

size_t kraker_get_post_body_len(void *connection) {
    if (!connection) return 0;
    HTTPConnection *conn = (HTTPConnection*)connection;
    return conn->body_len;
}

const char* kraker_get_header(void *connection, const char *name) {
    if (!connection || !name) return NULL;
    HTTPConnection *conn = (HTTPConnection*)connection;
    return find_header(conn->headers, conn->headers_end, name);
}

const char* kraker_get_query(void *connection) {
    if (!connection) return NULL;
    HTTPConnection *conn = (HTTPConnection*)connection;
    return conn->query;
}

const char* kraker_get_path(void *connection) {
    if (!connection) return NULL;
    HTTPConnection *conn = (HTTPConnection*)connection;
    return conn->uri;
}


KrakerPage* kraker_init(void) {
    KrakerPage *page = malloc(sizeof(KrakerPage));
    page->html = strdup("");
    page->css = strdup("");
    page->js = strdup("");
    page->json = NULL;
    page->is_json = 0;
    page->status_code = 200;
    return page;
}

void kraker_free(KrakerPage *page) {
    if (!page) return;
    free(page->html);
    free(page->css);
    free(page->js);
    if (page->json) free(page->json);
    free(page);
}

char* kraker_render(KrakerPage *page) {
    if (page->is_json) {
        return strdup(page->json);
    }
    
    size_t total = strlen(page->html) + strlen(page->css) + 
                   strlen(page->js) + 1024;
    char *full_page = malloc(total);
    
    sprintf(full_page, 
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        "    <meta charset=\"UTF-8\">\n"
        "    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n"
        "    <style>\n%s\n    </style>\n"
        "    <script>\n%s\n    </script>\n"
        "</head>\n"
        "<body>\n%s\n</body>\n"
        "</html>",
        page->css, page->js, page->html
    );
    
    return full_page;
}


void kraker_html_add(KrakerPage *page, const char *tag, const char *content) {
    char buffer[1024];
    snprintf(buffer, sizeof(buffer), "<%s>%s</%s>", tag, content, tag);
    char *new_html = malloc(strlen(page->html) + strlen(buffer) + 1);
    strcpy(new_html, page->html);
    strcat(new_html, buffer);
    free(page->html);
    page->html = new_html;
}

void kraker_html_add_attr(KrakerPage *page, const char *tag, const char *attr, 
                          const char *value, const char *content) {
    char buffer[1024];
    snprintf(buffer, sizeof(buffer), "<%s %s=\"%s\">%s</%s>", 
             tag, attr, value, content, tag);
    char *new_html = malloc(strlen(page->html) + strlen(buffer) + 1);
    strcpy(new_html, page->html);
    strcat(new_html, buffer);
    free(page->html);
    page->html = new_html;
}

void kraker_html_open(KrakerPage *page, const char *tag) {
    char buffer[128];
    snprintf(buffer, sizeof(buffer), "<%s>", tag);
    char *new_html = malloc(strlen(page->html) + strlen(buffer) + 1);
    strcpy(new_html, page->html);
    strcat(new_html, buffer);
    free(page->html);
    page->html = new_html;
}

void kraker_html_close(KrakerPage *page, const char *tag) {
    char buffer[128];
    snprintf(buffer, sizeof(buffer), "</%s>", tag);
    char *new_html = malloc(strlen(page->html) + strlen(buffer) + 1);
    strcpy(new_html, page->html);
    strcat(new_html, buffer);
    free(page->html);
    page->html = new_html;
}

void kraker_html_raw(KrakerPage *page, const char *html) {
    char *new_html = malloc(strlen(page->html) + strlen(html) + 1);
    strcpy(new_html, page->html);
    strcat(new_html, html);
    free(page->html);
    page->html = new_html;
}


void kraker_css_style(KrakerPage *page, const char *selector, 
                      const char *property, const char *value) {
    char buffer[512];
    snprintf(buffer, sizeof(buffer), "%s { %s: %s; }\n", selector, property, value);
    char *new_css = malloc(strlen(page->css) + strlen(buffer) + 1);
    strcpy(new_css, page->css);
    strcat(new_css, buffer);
    free(page->css);
    page->css = new_css;
}

void kraker_css_raw(KrakerPage *page, const char *css) {
    char *new_css = malloc(strlen(page->css) + strlen(css) + 1);
    strcpy(new_css, page->css);
    strcat(new_css, css);
    free(page->css);
    page->css = new_css;
}


void kraker_js_code(KrakerPage *page, const char *code) {
    char *new_js = malloc(strlen(page->js) + strlen(code) + 2);
    strcpy(new_js, page->js);
    strcat(new_js, code);
    strcat(new_js, "\n");
    free(page->js);
    page->js = new_js;
}

void kraker_js_raw(KrakerPage *page, const char *js) {
    char *new_js = malloc(strlen(page->js) + strlen(js) + 1);
    strcpy(new_js, page->js);
    strcat(new_js, js);
    free(page->js);
    page->js = new_js;
}

void kraker_json_set(KrakerPage *page, yyjson_doc *doc) {
    if (page->json) free(page->json);
    char *json_str = yyjson_write(doc, 0, NULL);
    page->json = json_str;
    page->is_json = 1;
}

void kraker_json_string(KrakerPage *page, const char *json_string) {
    if (page->json) free(page->json);
    page->json = strdup(json_string);
    page->is_json = 1;
}

char* kraker_json_get_string(KrakerRequest *req, const char *key) {
    if (!req->json_body) return NULL;
    yyjson_val *root = yyjson_doc_get_root(req->json_body);
    yyjson_val *val = yyjson_obj_get(root, key);
    if (val && yyjson_is_str(val)) {
        return (char*)yyjson_get_str(val);
    }
    return NULL;
}

int kraker_json_get_int(KrakerRequest *req, const char *key) {
    if (!req->json_body) return 0;
    yyjson_val *root = yyjson_doc_get_root(req->json_body);
    yyjson_val *val = yyjson_obj_get(root, key);
    if (val && yyjson_is_int(val)) {
        return yyjson_get_int(val);
    }
    return 0;
}

double kraker_json_get_double(KrakerRequest *req, const char *key) {
    if (!req->json_body) return 0.0;
    yyjson_val *root = yyjson_doc_get_root(req->json_body);
    yyjson_val *val = yyjson_obj_get(root, key);
    if (val && yyjson_is_real(val)) {
        return yyjson_get_real(val);
    }
    return 0.0;
}

yyjson_doc* kraker_json_create_doc(KrakerPage *page) {
    if (!page->json) return NULL;
    return yyjson_read(page->json, strlen(page->json), 0);
}


void kraker_template_register(const char *name, const char *content) {
    Template *tmpl = malloc(sizeof(Template));
    tmpl->name = strdup(name);
    tmpl->content = strdup(content);
    tmpl->next = templates;
    templates = tmpl;
}

TemplateContext* kraker_template_context_add(TemplateContext *ctx, 
                                             const char *key, 
                                             const char *value) {
    TemplateContext *item = malloc(sizeof(TemplateContext));
    item->key = strdup(key);
    item->value = strdup(value);
    item->next = ctx;
    return item;
}

void kraker_template_context_free(TemplateContext *ctx) {
    while (ctx) {
        TemplateContext *next = ctx->next;
        free(ctx->key);
        free(ctx->value);
        free(ctx);
        ctx = next;
    }
}

static char* render_template(const char *template, TemplateContext *ctx) {
    char *result = malloc(strlen(template) * 2 + 1024);
    if (!result) return NULL;
    result[0] = '\0';
    
    const char *p = template;
    while (*p) {
        if (*p == '{' && *(p+1) == '{') {
            p += 2;
            char key[128];
            int i = 0;
            while (*p && !(*p == '}' && *(p+1) == '}')) {
                if (i < 127) key[i++] = *p;
                p++;
            }
            key[i] = '\0';
            if (*p == '}' && *(p+1) == '}') p += 2;
            
            TemplateContext *c = ctx;
            char *value = NULL;
            while (c) {
                if (strcmp(c->key, key) == 0) { value = c->value; break; }
                c = c->next;
            }
            
            if (value) {
                strcat(result, value);
            } else {
                char buf[256];
                snprintf(buf, sizeof(buf), "{{%s}}", key);
                strcat(result, buf);
            }
        } else {
            char buf[2] = {*p, '\0'};
            strcat(result, buf);
            p++;
        }
    }
    
    return result;
}

void kraker_template_render(KrakerPage *page, const char *name, 
                            TemplateContext *context) {
    Template *current = templates;
    while (current) {
        if (strcmp(current->name, name) == 0) {
            char *rendered = render_template(current->content, context);
            if (rendered) {
                kraker_html_raw(page, rendered);
                free(rendered);
            }
            return;
        }
        current = current->next;
    }
}

void kraker_route(const char *method, const char *pattern, RouteHandler handler) {
    Route *route = malloc(sizeof(Route));
    route->method = strdup(method);
    route->pattern = strdup(pattern);
    route->handler = handler;
    
    char regex_pattern[1024];
    strcpy(regex_pattern, "^");
    const char *p = pattern;
    while (*p) {
        if (*p == ':') {
            strcat(regex_pattern, "([^/]+)");
            p++;
            while (*p && *p != '/') p++;
        } else if (*p == '*') {
            /* A star matches the rest of the path. */
            strcat(regex_pattern, ".*");
            p++;
        } else {
            char buf[2] = {*p, 0};
            strcat(regex_pattern, buf);
            p++;
        }
    }
    strcat(regex_pattern, "$");
    
    regcomp(&route->regex, regex_pattern, REG_EXTENDED);
    route->next = routes;
    routes = route;
}

static TemplateContext* parse_params(const char *pattern, const char *url) {
    TemplateContext *ctx = NULL;
    const char *p = pattern;
    const char *u = url;
    char key[64];
    char value[256];
    
    while (*p && *u) {
        if (*p == '*') {
            /* The rest of the path is matched by the star. */
            break;
        }
        if (*p == ':') {
            p++;
            int i = 0;
            while (*p && *p != '/') key[i++] = *p++;
            key[i] = '\0';

            int j = 0;
            while (*u && *u != '/') value[j++] = *u++;
            value[j] = '\0';

            ctx = kraker_template_context_add(ctx, key, value);
        } else {
            if (*p != *u) {
                kraker_template_context_free(ctx);
                return NULL;
            }
            p++;
            u++;
        }
    }

    if (*p == '*') return ctx;
    if (*p == '\0' && *u == '\0') return ctx;
    kraker_template_context_free(ctx);
    return NULL;
}

KrakerResponse* kraker_handle_request(const char *method, const char *url, 
                                       void *connection) {
    Route *current = routes;
    
    while (current) {
        if (strcmp(current->method, method) == 0) {
            if (regexec(&current->regex, url, 0, NULL, 0) == 0) {
                KrakerRequest req = {
                    .connection = connection,
                    .method = (char*)method,
                    .url = (char*)url,
                    .query_string = connection
                        ? ((HTTPConnection*)connection)->query : NULL,
                    .json_body = NULL,
                    .params = parse_params(current->pattern, url)
                };
                
                KrakerResponse *resp = current->handler(&req);
                kraker_template_context_free(req.params);
                return resp;
            }
        }
        current = current->next;
    }
    
    return kraker_response_error(404, "Not Found");
}

void kraker_free_routes(void) {
    Route *current = routes;
    while (current) {
        Route *next = current->next;
        free(current->method);
        free(current->pattern);
        regfree(&current->regex);
        free(current);
        current = next;
    }
    routes = NULL;
}

KrakerResponse* kraker_response_html(int status, const char *html) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("text/html; charset=utf-8");
    resp->body = strdup(html);
    resp->body_len = strlen(html);
    resp->json_doc = NULL;
    resp->extra_headers = NULL;
    return resp;
}

KrakerResponse* kraker_response_json(int status, yyjson_doc *doc) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("application/json; charset=utf-8");
    resp->body = yyjson_write(doc, 0, NULL);
    resp->body_len = resp->body ? strlen(resp->body) : 0;
    resp->json_doc = doc;
    resp->extra_headers = NULL;
    return resp;
}

KrakerResponse* kraker_response_text(int status, const char *text) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("text/plain; charset=utf-8");
    resp->body = strdup(text);
    resp->body_len = strlen(text);
    resp->json_doc = NULL;
    resp->extra_headers = NULL;
    return resp;
}

KrakerResponse* kraker_response_raw(int status, const char *content_type,
                                    const void *data, size_t len) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup(content_type ? content_type
                                             : "application/octet-stream");
    resp->body = malloc(len + 1);
    if (resp->body && len) memcpy(resp->body, data, len);
    if (resp->body) resp->body[len] = '\0';
    resp->body_len = len;
    resp->json_doc = NULL;
    resp->extra_headers = NULL;
    return resp;
}

KrakerResponse* kraker_response_error(int status, const char *message) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("application/json; charset=utf-8");
    
    yyjson_mut_doc *doc = yyjson_mut_doc_new(NULL);
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);
    yyjson_mut_obj_add(root, yyjson_mut_str(doc, "error"), yyjson_mut_str(doc, message));
    yyjson_mut_obj_add(root, yyjson_mut_str(doc, "status"), yyjson_mut_int(doc, status));
    
    yyjson_doc *immut_doc = yyjson_mut_doc_imut_copy(doc, NULL);
    yyjson_mut_doc_free(doc);
    
    resp->body = yyjson_write(immut_doc, 0, NULL);
    resp->body_len = resp->body ? strlen(resp->body) : 0;
    resp->json_doc = immut_doc;
    resp->extra_headers = NULL;
    return resp;
}

void kraker_response_add_header(KrakerResponse *resp, const char *name,
                                const char *value) {
    if (!resp || !name || !value) return;

    char line[1024];
    int n = snprintf(line, sizeof line, "%s: %s\n", name, value);
    if (n < 0 || (size_t)n >= sizeof line) return;

    if (!resp->extra_headers) {
        resp->extra_headers = strdup(line);
        return;
    }

    size_t len = strlen(resp->extra_headers);
    char *tmp = malloc(len + (size_t)n + 1);
    if (!tmp) return;

    memcpy(tmp, resp->extra_headers, len);
    memcpy(tmp + len, line, (size_t)n + 1);
    free(resp->extra_headers);
    resp->extra_headers = tmp;
}

void kraker_response_free(KrakerResponse *resp) {
    if (!resp) return;
    if (resp->content_type) free(resp->content_type);
    if (resp->body) free(resp->body);
    if (resp->extra_headers) free(resp->extra_headers);
    if (resp->json_doc) yyjson_doc_free(resp->json_doc);
    free(resp);
}

static void get_http_date(char *buf, size_t size) {
    time_t now = time(NULL);
    struct tm *tm = gmtime(&now);
    strftime(buf, size, "%a, %d %b %Y %H:%M:%S GMT", tm);
}

static int parse_http_request(HTTPConnection *conn) {
    char *p = conn->request;

    if (sscanf(p, "%15s %1023s %15s", conn->method, conn->uri, conn->version) != 3) {
        return 0;
    }

    /* Split the request target into path and query string. */
    conn->query = NULL;
    char *qm = strchr(conn->uri, '?');
    if (qm) {
        *qm = '\0';
        conn->query = qm + 1;
    }

    char *headers_end = strstr(p, "\r\n\r\n");
    if (!headers_end) {
        headers_end = strstr(p, "\n\n");
        if (!headers_end) return 0;
    }

    conn->headers = p + strlen(conn->method) + strlen(conn->uri) +
                    strlen(conn->version) + 4;
    *headers_end = '\0';
    conn->headers_end = headers_end;
    headers_end += 4;

    conn->body = headers_end;
    conn->body_len = conn->request_len - (size_t)(headers_end - conn->request);

    return 1;
}

/* Case-insensitive lookup of a request header.
 *
 * The returned pointer points into the connection's request buffer and the
 * value is terminated in place, so it stays valid for the whole request.
 * Looking a header up twice is safe, the value is not cut twice. */
static const char* find_header(char *headers, char *block_end,
                               const char *name) {
    if (!headers || !name || !block_end) return NULL;

    size_t nlen = strlen(name);
    char *p = headers;

    while (p < block_end) {
        /* A line ends with CRLF, the last one at the end of the block. A
         * value that an earlier lookup terminated ends the line as well. */
        char *eol = strstr(p, "\r\n");
        char *nul = strchr(p, '\0');

        char *end = (eol && eol < block_end) ? eol : block_end;
        if (nul && nul < end) end = nul;

        size_t line_len = (size_t)(end - p);

        if (line_len > nlen && strncasecmp(p, name, nlen) == 0 &&
            p[nlen] == ':') {
            char *v = p + nlen + 1;
            while (*v == ' ' || *v == '\t') v++;
            if (end < block_end) end[0] = '\0';   /* terminate the value */
            return v;
        }

        p = end + 1;
        if (p < block_end && *p == '\n') p++;
    }

    return NULL;
}

static char* get_header(HTTPConnection *conn, const char *name) {
    const char *v = find_header(conn->headers, conn->headers_end, name);
    if (!v) return NULL;
    return strdup(v);
}

/* A small buffered reader for the chunked transfer encoding. */
typedef struct {
    HTTPConnection *conn;
    const char *pending;   /* bytes that came with the header block */
    size_t pending_len;
    size_t pending_pos;
    char buf[4096];
    size_t len;
    size_t pos;
} chunk_reader;

static int chunk_fill(chunk_reader *r) {
    if (r->pos < r->len) return 1;

    r->pos = r->len = 0;
    ssize_t n = conn_read(r->conn, r->buf, sizeof r->buf);
    if (n <= 0) return 0;
    r->len = (size_t)n;
    return 1;
}

static int chunk_getc(chunk_reader *r) {
    if (r->pending_pos < r->pending_len)
        return (unsigned char)r->pending[r->pending_pos++];

    if (!chunk_fill(r)) return -1;
    return (unsigned char)r->buf[r->pos++];
}

/* Reads a line of the chunk header, without the line ending. */
static int chunk_read_line(chunk_reader *r, char *out, size_t outsz) {
    size_t n = 0;

    for (;;) {
        int c = chunk_getc(r);
        if (c < 0) return -1;
        if (c == '\n') break;
        if (n + 1 < outsz) out[n++] = (char)c;
    }

    if (n > 0 && out[n - 1] == '\r') n--;
    out[n] = '\0';
    return 0;
}

/* Reads a body that is sent with the chunked transfer encoding and stores
 * the decoded data in a fresh buffer.
 *
 * 'pending' holds the bytes that were read together with the header block,
 * they are the beginning of the chunked stream. */
static int read_chunked_body(HTTPConnection *conn, const char *pending,
                              size_t pending_len, char **out,
                              size_t *out_len) {
    chunk_reader reader = { conn, pending, pending_len, 0, {0}, 0, 0 };
    char line[256];
    char *data = NULL;
    size_t len = 0, cap = 0;

    for (;;) {
        if (chunk_read_line(&reader, line, sizeof line) != 0) {
            free(data);
            return -1;
        }

        /* the chunk size, maybe followed by extensions */
        char *end = line;
        while (*end && *end != ';') end++;
        char *stop = NULL;
        long size = strtol(line, &stop, 16);
        if (stop == line || size < 0) {
            free(data);
            return -1;
        }

        if (size == 0) {
            /* the trailer, it ends with an empty line */
            for (;;) {
                if (chunk_read_line(&reader, line, sizeof line) != 0) break;
                if (line[0] == '\0') break;
            }
            break;
        }

        if (len + (size_t)size + 1 > cap) {
            size_t ncap = cap ? cap : 8192;
            while (ncap < len + (size_t)size + 1) ncap *= 2;
            char *tmp = realloc(data, ncap);
            if (!tmp) {
                free(data);
                return -1;
            }
            data = tmp;
            cap = ncap;
        }

        for (long i = 0; i < size; i++) {
            int c = chunk_getc(&reader);
            if (c < 0) {
                free(data);
                return -1;
            }
            data[len++] = (char)c;
        }

        /* the line ending after the chunk */
        int c = chunk_getc(&reader);
        if (c == '\r') c = chunk_getc(&reader);
        if (c != '\n') {
            free(data);
            return -1;
        }
    }

    if (!data) {
        data = malloc(1);
        if (!data) return -1;
    }
    data[len] = '\0';

    *out = data;
    *out_len = len;
    return 0;
}

static void handle_http_request(HTTPConnection *conn) {
    char date_buf[64];
    get_http_date(date_buf, sizeof(date_buf));

    if (getenv("KRAKER_ACCESS_LOG")) {
        fprintf(stderr, "%s %s\n", conn->method, conn->uri);
        fflush(stderr);
    }

    if (strcmp(conn->method, "POST") == 0) {
        char *cl = get_header(conn, "Content-Length");
        if (cl) {
            int content_len = atoi(cl);
            free(cl);

            if (conn->body_len < (size_t)content_len) {
                char *buffer = malloc((size_t)content_len + 1);
                int total_read = 0;
                while (total_read < content_len) {
                    int n = conn_read(conn, buffer + total_read,
                                      (size_t)content_len - (size_t)total_read);
                    if (n <= 0) break;
                    total_read += n;
                }
                buffer[total_read] = '\0';

                char *new_body = malloc(conn->body_len + (size_t)total_read + 1);
                if (conn->body_len > 0) {
                    memcpy(new_body, conn->body, conn->body_len);
                }
                memcpy(new_body + conn->body_len, buffer, (size_t)total_read);
                new_body[conn->body_len + (size_t)total_read] = '\0';
                conn->body = new_body;
                conn->body_len += (size_t)total_read;
                free(buffer);
            }
        }
    }

    KrakerResponse *resp = kraker_handle_request(conn->method, conn->uri, conn);
    if (!resp) resp = kraker_response_error(500, "Internal Server Error");

    const char *status_text =
        resp->status_code == 200 ? "OK" :
        resp->status_code == 201 ? "Created" :
        resp->status_code == 204 ? "No Content" :
        resp->status_code == 301 ? "Moved Permanently" :
        resp->status_code == 302 ? "Found" :
        resp->status_code == 400 ? "Bad Request" :
        resp->status_code == 401 ? "Unauthorized" :
        resp->status_code == 403 ? "Forbidden" :
        resp->status_code == 404 ? "Not Found" :
        resp->status_code == 405 ? "Method Not Allowed" :
        resp->status_code == 409 ? "Conflict" :
        resp->status_code == 500 ? "Internal Server Error" : "Unknown";

    size_t body_len = resp->body_len ? resp->body_len
                                     : (resp->body ? strlen(resp->body) : 0);
    size_t extra_len = resp->extra_headers ? strlen(resp->extra_headers) : 0;
    size_t head_len = 256 + strlen(resp->content_type ? resp->content_type : "")
                      + extra_len;
    char *response = malloc(head_len + body_len + 1);
    if (!response) {
        kraker_response_free(resp);
        return;
    }

    int len = snprintf(response, head_len,
        "HTTP/1.1 %d %s\r\n"
        "Date: %s\r\n"
        "Server: Kraker/%s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "%s"
        "Connection: close\r\n"
        "\r\n",
        resp->status_code,
        status_text,
        date_buf,
        KRAKER_VERSION,
        resp->content_type ? resp->content_type : "application/octet-stream",
        body_len,
        extra_len ? resp->extra_headers : ""
    );

    if (body_len && resp->body) {
        memcpy(response + len, resp->body, body_len);
        len += (int)body_len;
    }
    response[len] = '\0';

    conn_write_all(conn, response, (size_t)len);

    server.requests_served++;
    server.bytes_transferred += (unsigned long)len;

    kraker_response_free(resp);
    free(response);
}

#define KRAKER_MAX_HEADER_BYTES (64 * 1024)

/* Locate the end of the header block. Returns the number of bytes up to and
 * including the blank line, or 0 when the block is not complete yet. */
static size_t find_header_end(const char *buf, size_t len) {
    for (size_t i = 0; i + 1 < len; i++) {
        if (buf[i] == '\n') {
            if (buf[i + 1] == '\n') return i + 2;
            if (i + 2 < len && buf[i + 1] == '\r' && buf[i + 2] == '\n')
                return i + 3;
        }
    }
    return 0;
}

static void* client_handler(void *arg) {
    HTTPConnection conn = *(HTTPConnection*)arg;
    free(arg);

    if (conn.use_tls) {
        if (kraker_tls_accept(conn.sockfd, &conn.ssl) != 0) {
            fprintf(stderr, "kraker tls: handshake failed\n");
            close(conn.sockfd);
            return NULL;
        }
    }

    size_t cap = 16384, len = 0;
    char *buffer = malloc(cap);
    if (!buffer) {
        if (conn.use_tls) kraker_tls_close(conn.ssl, conn.sockfd);
        close(conn.sockfd);
        return NULL;
    }

    /* Read until the header block is complete. */
    size_t header_len = 0;
    for (;;) {
        header_len = find_header_end(buffer, len);
        if (header_len) break;
        if (len >= KRAKER_MAX_HEADER_BYTES) break;

        if (len == cap) {
            size_t ncap = cap * 2;
            char *nbuf = realloc(buffer, ncap);
            if (!nbuf) { free(buffer); goto fail; }
            buffer = nbuf;
            cap = ncap;
        }

        ssize_t n = conn_read(&conn, buffer + len, cap - len);
        if (n <= 0) break;
        len += (size_t)n;
    }

    if (!header_len) {
        free(buffer);
        goto fail;
    }

    /* The request is a string for the parser, it needs a terminator. */
    if (len == cap) {
        char *nbuf = realloc(buffer, cap + 1);
        if (!nbuf) {
            free(buffer);
            goto fail;
        }
        buffer = nbuf;
        cap += 1;
    }
    buffer[len] = '\0';

    conn.request = buffer;
    conn.request_len = len;

    if (!parse_http_request(&conn)) {
        const char *bad_request =
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 11\r\n"
            "\r\n"
            "Bad Request";
        conn_write(&conn, bad_request, strlen(bad_request));
        free(conn.request);
        if (conn.use_tls) kraker_tls_close(conn.ssl, conn.sockfd);
        close(conn.sockfd);
        return NULL;
    }

    /* The client may wait for us before it sends the body. */
    {
        const char *expect = find_header(conn.headers, conn.headers_end,
                                         "Expect");
        if (expect && strcasestr(expect, "100-continue")) {
            const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
            conn_write(&conn, cont, strlen(cont));
        }
    }

    /* Read the rest of the body announced by Content-Length. */
    {
        const char *te = find_header(conn.headers, conn.headers_end,
                                     "Transfer-Encoding");

        if (te && strcasestr(te, "chunked")) {
            /* The body comes in chunks, they have to be decoded. */
            char *data = NULL;
            size_t data_len = 0;
            size_t body_off = (size_t)(conn.body - buffer);

            if (read_chunked_body(&conn, buffer + body_off,
                                  len - body_off, &data, &data_len) != 0) {
                free(conn.request);
                goto fail;
            }

            conn.body_alloc = data;
            conn.body = data;
            conn.body_len = data_len;
        } else {
            const char *cl = find_header(conn.headers, conn.headers_end,
                                         "Content-Length");
            if (cl) {
                long want = atol(cl);
                if (want > 0 && conn.body_len < (size_t)want) {
                    size_t need = (size_t)want;
                    size_t header_off = (size_t)(conn.headers - buffer);
                    size_t header_end_off = (size_t)(conn.headers_end - buffer);
                    size_t body_off = (size_t)(conn.body - buffer);

                    while (conn.body_len < need) {
                        if (len == cap) {
                            size_t ncap = cap * 2;
                            if (ncap < need + 1) ncap = need + 1;
                            char *nbuf = realloc(buffer, ncap);
                            if (!nbuf) { free(conn.request); goto fail; }
                            buffer = nbuf;
                            cap = ncap;
                            conn.request = buffer;
                            conn.headers = buffer + header_off;
                            conn.headers_end = buffer + header_end_off;
                            conn.body = buffer + body_off;
                        }

                        ssize_t n = conn_read(&conn, buffer + len, cap - len);
                        if (n <= 0) break;
                        len += (size_t)n;
                        conn.body_len = len - body_off;
                    }
                    conn.request_len = len;
                }
            }
        }
    }

    handle_http_request(&conn);

    free(conn.body_alloc);
    free(conn.request);
    if (conn.use_tls) kraker_tls_close(conn.ssl, conn.sockfd);
    close(conn.sockfd);
    return NULL;

fail:
    free(conn.body_alloc);
    if (conn.use_tls) kraker_tls_close(conn.ssl, conn.sockfd);
    close(conn.sockfd);
    return NULL;
}

static void* server_loop(void *arg) {
    ServerListener *listener = (ServerListener*)arg;
    
    while (server.running) {
        struct sockaddr_in client_addr;
        socklen_t addr_len = sizeof(client_addr);
        
        int client_fd = accept(listener->fd, (struct sockaddr*)&client_addr, &addr_len);
        if (client_fd < 0) {
            if (server.running) {
                usleep(10000);
            }
            continue;
        }
        
        HTTPConnection *conn = calloc(1, sizeof(HTTPConnection));
        if (!conn) {
            close(client_fd);
            continue;
        }
        conn->sockfd = client_fd;
        conn->use_tls = listener->tls;
        conn->ssl = NULL;
        conn->client_addr = client_addr;
        
        pthread_t thread;
        pthread_create(&thread, NULL, client_handler, conn);
        pthread_detach(thread);
    }
    
    return NULL;
}

static int start_listener(ServerListener *listener, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 0;
    }
    
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(port);
    
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return 0;
    }
    
    if (listen(fd, 10) < 0) {
        perror("listen");
        close(fd);
        return 0;
    }
    
    listener->port = port;
    listener->fd = fd;
    if (!server.running) {
        server.requests_served = 0;
        server.bytes_transferred = 0;
    }
    server.running = 1;
    pthread_create(&listener->thread, NULL, server_loop, listener);
    return 1;
}

int kraker_start_server(int port) {
    signal(SIGPIPE, SIG_IGN);
    
    if (http_listener.fd >= 0) {
        fprintf(stderr, "\u26a0 - HTTP server already running\n");
        return 0;
    }
    
    if (!start_listener(&http_listener, port)) {
        return 0;
    }
    
    printf("\n");
    printf("Kraker v%s                 \n", KRAKER_VERSION);
    printf("IP: http://localhost:%d                        \n", port);
    printf("Ctrl+C to stop");
    printf("\n");
    
    return 1;
}

int kraker_start_tls_server(int port) {
    signal(SIGPIPE, SIG_IGN);
    
    if (tls_listener.fd >= 0) {
        fprintf(stderr, "\u26a0 - HTTPS server already running\n");
        return 0;
    }
    if (!kraker_tls_ready()) {
        fprintf(stderr, "kraker: no TLS certificate loaded "
                        "(call kraker_tls_load first)\n");
        return 0;
    }
    
    if (!start_listener(&tls_listener, port)) {
        return 0;
    }
    
    printf("\n");
    printf("Kraker v%s (TLS)           \n", KRAKER_VERSION);
    printf("IP: https://localhost:%d                       \n", port);
    printf("Ctrl+C to stop");
    printf("\n");
    
    return 1;
}

void kraker_stop_server(void) {
    if (!server.running) return;
    
    server.running = 0;
    
    if (http_listener.fd >= 0) {
        shutdown(http_listener.fd, SHUT_RDWR);
        close(http_listener.fd);
        pthread_join(http_listener.thread, NULL);
        http_listener.fd = -1;
    }
    if (tls_listener.fd >= 0) {
        shutdown(tls_listener.fd, SHUT_RDWR);
        close(tls_listener.fd);
        pthread_join(tls_listener.thread, NULL);
        tls_listener.fd = -1;
    }
    
    printf("- Requests served: %lu                            \n", server.requests_served);
    printf("- Bytes transferred: %lu                          \n", server.bytes_transferred);
}
