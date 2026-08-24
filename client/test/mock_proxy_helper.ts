import * as http from 'http';
import * as net from 'net';
import { WebSocketServer, WebSocket as WsWebSocket } from 'ws';

export interface MockProxyOptions {
  binarySha256?: string | null;
  sourceCodeUrl?: string | null;
  privacyStatus?: number;
  privacyBody?: any;
}

export interface MockProxyInstance {
  server: http.Server;
  wsServer: WebSocketServer;
  port: number;
  url: string;
  close: () => Promise<void>;
}

export async function createMockProxyServer(options: MockProxyOptions = {}): Promise<MockProxyInstance> {
  const binarySha256 =
    options.binarySha256 !== undefined
      ? options.binarySha256
      : 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

  const sourceCodeUrl =
    options.sourceCodeUrl !== undefined
      ? options.sourceCodeUrl
      : 'https://github.com/chronosirius/syfetch';

  const privacyStatusCode = options.privacyStatus ?? 200;

  const server = http.createServer((req, res) => {
    const url = new URL(req.url || '', `http://${req.headers.host}`);
    if (url.pathname === '/privacy') {
      res.writeHead(privacyStatusCode, {
        'Content-Type': 'application/json',
        'Access-Control-Allow-Origin': '*',
      });
      if (options.privacyBody !== undefined) {
        res.end(typeof options.privacyBody === 'string' ? options.privacyBody : JSON.stringify(options.privacyBody));
        return;
      }
      const respObj: any = {
        status: 'ok',
        name: 'syfetch-test-proxy',
        version: '1.0.0',
        privacy: {
          type: 'blind-proxy',
          description: 'syfetch test proxy',
          zeroKnowledge: true,
        },
      };
      if (binarySha256 !== null) {
        respObj.binary_sha256 = binarySha256;
        respObj.privacy.binarySha256 = binarySha256;
      }
      if (sourceCodeUrl !== null) {
        respObj.source_code_url = sourceCodeUrl;
        respObj.privacy.sourceCodeUrl = sourceCodeUrl;
      }
      res.end(JSON.stringify(respObj));
      return;
    }

    if (url.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok' }));
      return;
    }

    res.writeHead(404);
    res.end('Not Found');
  });

  const wsServer = new WebSocketServer({ server });

  wsServer.on('connection', (ws, req) => {
    const url = new URL(req.url || '', `http://${req.headers.host}`);
    const target = url.searchParams.get('target');
    if (!target) {
      ws.close();
      return;
    }

    const [host, portStr] = target.split(':');
    const port = parseInt(portStr || '443', 10);

    const earlyMsgs: Buffer[] = [];
    let tcpConnected = false;

    const tcpSocket = net.connect(port, host, () => {
      tcpConnected = true;
      for (const m of earlyMsgs) {
        tcpSocket.write(m);
      }
      earlyMsgs.length = 0;
    });

    ws.on('message', (msg: any) => {
      const buf = Buffer.isBuffer(msg) ? msg : Buffer.from(msg);
      if (tcpConnected) {
        tcpSocket.write(buf);
      } else {
        earlyMsgs.push(buf);
      }
    });

    tcpSocket.on('data', (chunk: Buffer) => {
      if (ws.readyState === WsWebSocket.OPEN) {
        ws.send(chunk);
      }
    });

    tcpSocket.on('error', () => ws.close());
    tcpSocket.on('close', () => ws.close());
    ws.on('close', () => tcpSocket.destroy());
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const port = (server.address() as any).port;

  return {
    server,
    wsServer,
    port,
    url: `ws://127.0.0.1:${port}/ws`,
    close: async () => {
      await new Promise<void>((resolve) => wsServer.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
