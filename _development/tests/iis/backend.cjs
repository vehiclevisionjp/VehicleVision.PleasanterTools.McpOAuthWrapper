// IIS の通し確認（#372）で、ARR の背後に置く簡易バックエンド。Pleasanter の代わりに、振り分けと転送ヘッダー、SSE の流れ方を見る。
// 使い方: node backend.cjs <ポート>（127.0.0.1 だけで待ち受ける）
//   /mcp 以下  : 受け取った要求の経路・Host・X-Forwarded-* を JSON で返す（認証情報は扱わない）
//   /sse       : text/event-stream で、1 秒おきに 5 件のイベントを送って閉じる（途中でバッファーされないかを見る）
//   /health    : 200
'use strict';
const http = require('node:http');

const port = Number(process.argv[2]);
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  console.error('ポートを指定してください。');
  process.exit(2);
}

const header = (req, name) => {
  const value = req.headers[name];
  return Array.isArray(value) ? value.join(',') : (value ?? '');
};

const server = http.createServer((req, res) => {
  const path = (req.url ?? '/').split('?')[0];
  if (path === '/sse') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
    let sent = 0;
    const send = () => {
      sent += 1;
      res.write(`data: event-${sent}\n\n`);
      if (sent >= 5) {
        clearInterval(timer);
        res.end();
      }
    };
    const timer = setInterval(send, 1000);
    req.on('close', () => clearInterval(timer));
    send();
    return;
  }
  if (path === '/health') {
    res.writeHead(200, { 'Content-Type': 'text/plain' });
    res.end('ok');
    return;
  }
  if (path === '/mcp' || path.startsWith('/mcp/')) {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({
      backend: true,
      path,
      host: header(req, 'host'),
      xForwardedFor: header(req, 'x-forwarded-for'),
      xForwardedProto: header(req, 'x-forwarded-proto'),
      xForwardedHost: header(req, 'x-forwarded-host'),
    }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end('backend: not found');
});

server.listen(port, '127.0.0.1');
