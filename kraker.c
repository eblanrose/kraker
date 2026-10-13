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
    char *body;
    size_t body_len;
    struct sockaddr_in client_addr;
};

static Template *templates = NULL;
static Route *routes = NULL;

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
                    .query_string = NULL,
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
    resp->json_doc = NULL;
    return resp;
}

KrakerResponse* kraker_response_json(int status, yyjson_doc *doc) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("application/json; charset=utf-8");
    resp->body = yyjson_write(doc, 0, NULL);
    resp->json_doc = doc;
    return resp;
}

KrakerResponse* kraker_response_text(int status, const char *text) {
    KrakerResponse *resp = malloc(sizeof(KrakerResponse));
    resp->status_code = status;
    resp->content_type = strdup("text/plain; charset=utf-8");
    resp->body = strdup(text);
    resp->json_doc = NULL;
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
    resp->json_doc = immut_doc;
    return resp;
}

void kraker_response_free(KrakerResponse *resp) {
    if (!resp) return;
    if (resp->content_type) free(resp->content_type);
    if (resp->body) free(resp->body);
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
    
    char *headers_end = strstr(p, "\r\n\r\n");
    if (!headers_end) {
        headers_end = strstr(p, "\n\n");
        if (!headers_end) return 0;
    }
    
    conn->headers = p + strlen(conn->method) + strlen(conn->uri) + 
                    strlen(conn->version) + 3;
    *headers_end = '\0';
    headers_end += 4;
    
    conn->body = headers_end;
    conn->body_len = conn->request_len - (headers_end - conn->request);
    
    return 1;
}

static char* get_header(HTTPConnection *conn, const char *name) {
    if (!conn->headers) return NULL;
    
    char *p = conn->headers;
    char search[64];
    snprintf(search, sizeof(search), "%s:", name);
    
    while (*p) {
        if (strncasecmp(p, search, strlen(search)) == 0) {
            p += strlen(search);
            while (*p == ' ' || *p == '\t') p++;
            char *end = strstr(p, "\r\n");
            if (!end) end = strchr(p, '\n');
            if (!end) return NULL;
            size_t len = end - p;
            char *value = malloc(len + 1);
            strncpy(value, p, len);
            value[len] = '\0';
            return value;
        }
        p = strstr(p, "\r\n");
        if (!p) break;
        p += 2;
    }
    return NULL;
}

static void handle_http_request(HTTPConnection *conn) {
    char date_buf[64];
    get_http_date(date_buf, sizeof(date_buf));
    
    if (strcmp(conn->method, "POST") == 0) {
        char *cl = get_header(conn, "Content-Length");
        if (cl) {
            int content_len = atoi(cl);
            free(cl);
            
            if (conn->body_len < content_len) {
                char *buffer = malloc(content_len + 1);
                int total_read = 0;
                while (total_read < content_len) {
                    int n = conn_read(conn, buffer + total_read, 
                                      content_len - total_read);
                    if (n <= 0) break;
                    total_read += n;
                }
                buffer[total_read] = '\0';
                
                char *new_body = malloc(conn->body_len + total_read + 1);
                if (conn->body_len > 0) {
                    memcpy(new_body, conn->body, conn->body_len);
                }
                memcpy(new_body + conn->body_len, buffer, total_read);
                new_body[conn->body_len + total_read] = '\0';
                conn->body = new_body;
                conn->body_len += total_read;
                free(buffer);
            }
        }
    }
    
    KrakerResponse *resp = kraker_handle_request(conn->method, conn->uri, conn);
    
    char response[65536];
    int len = snprintf(response, sizeof(response),
        "HTTP/1.1 %d %s\r\n"
        "Date: %s\r\n"
        "Server: Kraker/%s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        resp->status_code,
        resp->status_code == 200 ? "OK" :
        resp->status_code == 302 ? "Found" :
        resp->status_code == 404 ? "Not Found" :
        resp->status_code == 405 ? "Method Not Allowed" :
        resp->status_code == 500 ? "Internal Server Error" : "Unknown",
        date_buf,
        KRAKER_VERSION,
        resp->content_type,
        strlen(resp->body),
        resp->body
    );
    
    conn_write(conn, response, len);
    
    server.requests_served++;
    server.bytes_transferred += len;
    
    kraker_response_free(resp);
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
    
    char buffer[65536];
    int n = conn_read(&conn, buffer, sizeof(buffer) - 1);
    if (n <= 0) {
        if (conn.use_tls) kraker_tls_close(conn.ssl, conn.sockfd);
        close(conn.sockfd);
        return NULL;
    }
    buffer[n] = '\0';
    conn.request = strdup(buffer);
    conn.request_len = n;
    
    if (parse_http_request(&conn)) {
        handle_http_request(&conn);
    } else {
        const char *bad_request = 
            "HTTP/1.1 400 Bad Request\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 11\r\n"
            "\r\n"
            "Bad Request";
        conn_write(&conn, bad_request, strlen(bad_request));
    }
    
    free(conn.request);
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
        
        HTTPConnection *conn = malloc(sizeof(HTTPConnection));
        conn->sockfd = client_fd;
        conn->use_tls = listener->tls;
        conn->ssl = NULL;
        conn->client_addr = client_addr;
        conn->request = NULL;
        conn->request_len = 0;
        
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
