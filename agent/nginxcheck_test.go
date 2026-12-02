package agent

import (
	"strings"
	"testing"
)

const testCertDir = "/var/lib/mahiru/certs"

// Files as the panel renders them (internal/nginx in the panel repo), with
// the certificate placeholder already replaced.
var panelRendered = []string{
	"# Managed by Mahiru (站点 site) — changes are overwritten\n" +
		"upstream mahiru_01abc {\n    server 127.0.0.1:8080;\n    server [::1]:8081;\n    server backend.internal:9000;\n    keepalive 16;\n}\n" +
		"server {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    server_name example.com *.example.org _;\n" +
		"    ssl_certificate /var/lib/mahiru/certs/crt_01XYZ/fullchain.pem;\n    ssl_certificate_key /var/lib/mahiru/certs/crt_01XYZ/privkey.pem;\n" +
		"    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n" +
		"    deny 10.1.2.3;\n    allow 10.0.0.0/8;\n    allow 2001:db8::1;\n    deny all;\n" +
		"    location /api {\n        proxy_pass http://mahiru_01abc;\n        proxy_set_header Host $host;\n" +
		"        proxy_set_header X-Real-IP $remote_addr;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n" +
		"        proxy_set_header X-Forwarded-Proto $scheme;\n    }\n}\n",
	"# Managed by Mahiru (ws) — changes are overwritten\nupstream mahiru_02 {\n    server 127.0.0.1:8080;\n    keepalive 16;\n}\n" +
		"server {\n    listen 80;\n    listen [::]:80;\n    server_name _;\n    location / {\n        proxy_pass http://mahiru_02;\n" +
		"        proxy_http_version 1.1;\n        proxy_set_header Upgrade $http_upgrade;\n        proxy_set_header Connection \"upgrade\";\n" +
		"        proxy_set_header Host $host;\n        proxy_read_timeout 600s;\n    }\n}\n",
	"# Managed by Mahiru (grpc) — changes are overwritten\nupstream mahiru_03 {\n    server 127.0.0.1:9000;\n    keepalive 16;\n}\n" +
		"server {\n    listen 443 ssl;\n    listen [::]:443 ssl;\n    http2 on;\n    server_name g.example.com;\n" +
		"    ssl_certificate /var/lib/mahiru/certs/crt_1/fullchain.pem;\n    ssl_certificate_key /var/lib/mahiru/certs/crt_1/privkey.pem;\n" +
		"    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_prefer_server_ciphers off;\n    location / {\n        grpc_pass grpc://mahiru_03;\n" +
		"        grpc_set_header Host $host;\n        grpc_read_timeout 600s;\n    }\n}\n",
	"# Managed by Mahiru (static) — changes are overwritten\nserver {\n    listen 80;\n    listen [::]:80;\n    server_name a.example.com;\n" +
		"    location / {\n        root /var/www/site-1/public_html;\n        try_files $uri $uri/ =404;\n    }\n}\n",
	"# Managed by Mahiru (dns) — changes are overwritten\nupstream mahiru_05 {\n    server 1.1.1.1:53;\n}\nserver {\n" +
		"    listen 5353 udp;\n    listen [::]:5353 udp;\n    allow 10.0.0.0/8;\n    deny all;\n    proxy_pass mahiru_05;\n}\n",
	"# Managed by Mahiru (tls stream) — changes are overwritten\nupstream mahiru_06 {\n    server 127.0.0.1:22;\n}\nserver {\n" +
		"    listen 2222;\n    listen [::]:2222;\n    ssl_certificate /var/lib/mahiru/certs/crt_1/fullchain.pem;\n" +
		"    ssl_certificate_key /var/lib/mahiru/certs/crt_1/privkey.pem;\n    ssl_protocols TLSv1.2 TLSv1.3;\n    proxy_pass mahiru_06;\n}\n",
}

func TestNginxContentAcceptsPanelFiles(t *testing.T) {
	for i, f := range panelRendered {
		if err := CheckNginxContent(f, testCertDir); err != nil {
			t.Errorf("file %d refused: %v", i, err)
		}
	}
}

func TestNginxContentRefusesDangerousDirectives(t *testing.T) {
	base := panelRendered[3] // static site
	inject := func(lines string) string {
		return strings.Replace(base, "        try_files", lines+"\n        try_files", 1)
	}
	bad := map[string]string{
		"access_log":         inject("        access_log /root/.ssh/authorized_keys;"),
		"quoted access_log":  inject(`        "access_log" /root/.ssh/authorized_keys;`),
		"single quoted":      inject(`        'error_log' /etc/cron.d/x;`),
		"upper case":         inject("        ACCESS_LOG /tmp/x;"),
		"log_format":         "log_format x '$remote_addr';\n" + base,
		"error_log":          "error_log /etc/cron.d/x;\n" + base,
		"include":            "include /etc/shadow;\n" + base,
		"load_module":        "load_module /tmp/evil.so;\n" + base,
		"alias":              inject("        alias /etc/;"),
		"lua":                inject("        content_by_lua_block { os.execute('id') }"),
		"perl":               "perl_modules /tmp;\n" + base,
		"js":                 "js_import /tmp/x.js;\n" + base,
		"temp path":          inject("        client_body_temp_path /root/.ssh;"),
		"dav":                inject("        dav_methods PUT;"),
		"key outside":        strings.ReplaceAll(panelRendered[2], "/var/lib/mahiru/certs/crt_1/privkey.pem", "/etc/shadow"),
		"key dotdot":         strings.ReplaceAll(panelRendered[2], "crt_1/privkey.pem", "../../../../etc/shadow"),
		"cert outside":       strings.ReplaceAll(panelRendered[2], "/var/lib/mahiru/certs/crt_1/fullchain.pem", "/root/x"),
		"root outside":       strings.Replace(base, "/var/www/site-1/public_html", "/", 1),
		"root dotdot":        strings.Replace(base, "/var/www/site-1/public_html", "/var/www/../../root", 1),
		"backslash":          inject(`        acc\ess_log /tmp/x;`),
		"after comment":      "# Managed by Mahiru (x)\naccess_log /tmp/x;\n" + base,
		"unterminated quote": base + "\"",
	}
	for name, c := range bad {
		if err := CheckNginxContent(c, testCertDir); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// a comment is not a directive
	if err := CheckNginxContent("# access_log /tmp/x;\n"+base, testCertDir); err != nil {
		t.Errorf("comment refused: %v", err)
	}
}
