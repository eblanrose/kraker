#include "kraker.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define PORT 8888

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


int main() {
    kraker_route("GET", "/", index_handler);
    kraker_route("GET", "/*", index_handler);
    
    if (!kraker_start_server(PORT)) {
        kraker_free_routes();
        return 1;
    }
    
    getchar();
    
    kraker_stop_server();
    kraker_free_routes();
    printf("Goodbye!\n");
    
    return 0;
}

