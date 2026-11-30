# 公開側 /mcp と OAuth のディスカバリーは検証用アプリ（ラッパーの想定）へ。Pleasanter の /mcp は公開しない
location = /mcp            { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy.inc; }
location /mcp/             { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy.inc; }
location /.well-known/     { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy.inc; }
location /wrapper/         { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy.inc; }

location / {
    proxy_pass http://vv211-pleasanter:8080;
    include /etc/nginx/vv211-proxy.inc;
}
