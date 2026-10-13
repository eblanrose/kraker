#include "kraker.h"
#include "kraker_tls.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PORT 8888
#define TLS_PORT 8443

KrakerResponse* index_handler(KrakerRequest *req) {
    (void)req;
    
    KrakerPage *page = kraker_init();
    
    kraker_css_style(page, "*", "margin", "0");
    kraker_css_style(page, "*", "padding", "0");
    kraker_css_style(page, "*", "box-sizing", "border-box");
    kraker_css_style(page, "html", "height", "100%");
    kraker_css_style(page, "body", "background", "#1a1a1a");
    kraker_css_style(page, "body", "font-family", "'Liberation Mono', 'Courier New', monospace");
    kraker_css_style(page, "body", "font-size", "16px");
    kraker_css_style(page, "body", "color", "#c0c0c0");
    kraker_css_style(page, "body", "height", "100%");
    kraker_css_style(page, "body", "display", "flex");
    kraker_css_style(page, "body", "justify-content", "center");
    kraker_css_style(page, "body", "align-items", "center");
    kraker_css_style(page, "body", "background", "radial-gradient(ellipse at center, #2a2a2a 0%, #0d0d0d 100%)");
    kraker_css_style(page, "a", "color", "#88ccff");
    kraker_css_style(page, "a", "text-decoration", "none");
    kraker_css_style(page, "a:hover", "color", "#ffffff");
    kraker_css_style(page, ".container", "text-align", "center");
    kraker_css_style(page, ".container", "padding", "40px");
    kraker_css_style(page, ".logo", "font-size", "48px");
    kraker_css_style(page, ".logo", "color", "#88ccff");
    kraker_css_style(page, ".logo", "margin-bottom", "10px");
    kraker_css_style(page, ".logo", "letter-spacing", "4px");
    kraker_css_style(page, ".title", "font-size", "28px");
    kraker_css_style(page, ".title", "color", "#c0c0c0");
    kraker_css_style(page, ".title", "margin-bottom", "5px");
    kraker_css_style(page, ".subtitle", "font-size", "18px");
    kraker_css_style(page, ".subtitle", "color", "#666");
    kraker_css_style(page, ".subtitle", "margin-bottom", "30px");
    kraker_css_style(page, ".version", "font-size", "13px");
    kraker_css_style(page, ".version", "color", "#444");
    kraker_css_style(page, ".version", "margin-top", "20px");
    kraker_css_style(page, ".version", "letter-spacing", "2px");
    kraker_css_style(page, ".divider", "width", "60px");
    kraker_css_style(page, ".divider", "height", "2px");
    kraker_css_style(page, ".divider", "background", "#333");
    kraker_css_style(page, ".divider", "margin", "20px auto");
    kraker_css_style(page, ".status", "display", "inline-block");
    kraker_css_style(page, ".status", "padding", "4px 12px");
    kraker_css_style(page, ".status", "border", "1px solid #333");
    kraker_css_style(page, ".status", "border-radius", "20px");
    kraker_css_style(page, ".status", "font-size", "12px");
    kraker_css_style(page, ".status", "color", "#555");
    kraker_css_style(page, ".status", "letter-spacing", "1px");
    kraker_css_style(page, ".status .dot", "display", "inline-block");
    kraker_css_style(page, ".status .dot", "width", "6px");
    kraker_css_style(page, ".status .dot", "height", "6px");
    kraker_css_style(page, ".status .dot", "border-radius", "50%");
    kraker_css_style(page, ".status .dot", "background", "#44ff88");
    kraker_css_style(page, ".status .dot", "margin-right", "6px");
    kraker_css_style(page, ".status .dot", "animation", "pulse 2s infinite");
    kraker_css_style(page, "@keyframes pulse", "0%", "{ opacity: 1; }");
    kraker_css_style(page, "@keyframes pulse", "50%", "{ opacity: 0.3; }");
    kraker_css_style(page, "@keyframes pulse", "100%", "{ opacity: 1; }");
    
    kraker_js_code(page,
        "console.log('Kraker is running!');\n"
        "console.log('Version: " KRAKER_VERSION "');\n"
        "document.addEventListener('DOMContentLoaded', function() {\n"
        "    console.log('Hello World!');\n"
        "});\n"
    );
    
    kraker_html_open(page, "div class='container'");
    
    kraker_html_add(page, "div class='logo'", ":D");
    kraker_html_add(page, "div class='title'", "Kraker workz!");
    kraker_html_add(page, "div class='subtitle'", "Hello World!!1!!!!");
    
    kraker_html_add(page, "div class='divider'", "");
    
    char status[128];
    snprintf(status, sizeof(status), 
        "<span class='status'><span class='dot'></span>online · v%s</span>",
        KRAKER_VERSION);
    kraker_html_raw(page, status);
    
    kraker_html_add(page, "div class='version'", "");
    
    kraker_html_close(page, "div");
    
    char *html = kraker_render(page);
    kraker_free(page);
    
    KrakerResponse *resp = kraker_response_html(200, html);
    free(html);
    return resp;
}


static void print_usage(const char *argv0) {
    printf(
        "Kraker v%s\n"
        "Usage: %s [options]\n"
        "\n"
        "Options:\n"
        "  --port N        Plain HTTP port (default %d)\n"
        "  --no-http       Disable plain HTTP\n"
        "  --tls           Enable HTTPS\n"
        "  --tls-port N    HTTPS port (default %d)\n"
        "  --cert FILE     Certificate, PEM or DER (default certs/cert.pem)\n"
        "  --key FILE      RSA private key, PKCS#1/PKCS#8 PEM or DER\n"
        "                  (default certs/key.pem)\n"
        "  -h, --help      Show this help\n",
        KRAKER_VERSION, argv0, PORT, TLS_PORT);
}

int main(int argc, char **argv) {
    int http_port = PORT;
    int tls_port = TLS_PORT;
    int http_enabled = 1;
    int tls_enabled = 0;
    const char *cert_path = "certs/cert.pem";
    const char *key_path = "certs/key.pem";

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            http_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--tls-port") == 0 && i + 1 < argc) {
            tls_port = atoi(argv[++i]);
        } else if (strcmp(argv[i], "--cert") == 0 && i + 1 < argc) {
            cert_path = argv[++i];
        } else if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "--tls") == 0) {
            tls_enabled = 1;
        } else if (strcmp(argv[i], "--no-http") == 0) {
            http_enabled = 0;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "kraker: unknown option '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!http_enabled && !tls_enabled) {
        fprintf(stderr, "kraker: nothing to serve (HTTP disabled and TLS off)\n");
        return 2;
    }

    if (tls_enabled && kraker_tls_load(cert_path, key_path) != 0) {
        fprintf(stderr, "kraker: failed to load TLS certificate/key\n");
        return 1;
    }

    kraker_route("GET", "/", index_handler);
    kraker_route("GET", "/*", index_handler);

    int started = 0;
    if (http_enabled) {
        if (!kraker_start_server(http_port)) {
            kraker_free_routes();
            kraker_tls_unload();
            return 1;
        }
        started = 1;
    }
    if (tls_enabled) {
        if (!kraker_start_tls_server(tls_port)) {
            kraker_stop_server();
            kraker_free_routes();
            kraker_tls_unload();
            return 1;
        }
        started = 1;
    }

    if (!started) {
        kraker_free_routes();
        kraker_tls_unload();
        return 1;
    }

    getchar();

    kraker_stop_server();
    kraker_free_routes();
    kraker_tls_unload();
    printf("Goodbye!\n");

    return 0;
}

