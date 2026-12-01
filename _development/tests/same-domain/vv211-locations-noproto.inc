location = /mcp            { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy-noproto.inc; }
location /.well-known/     { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy-noproto.inc; }
location /wrapper/         { proxy_pass http://vv211-probe:8080; include /etc/nginx/vv211-proxy-noproto.inc; }
location / {
    proxy_pass http://vv211-pleasanter:8080;
    include /etc/nginx/vv211-proxy-noproto.inc;
}
