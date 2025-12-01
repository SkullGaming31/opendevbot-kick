#!/usr/bin/env node
const localtunnel = require('localtunnel');

const port = process.env.PORT ? Number(process.env.PORT) : 3000;
const subdomain = process.env.LOCALTUNNEL_SUBDOMAIN || process.env.TUNNEL_SUBDOMAIN || undefined;

let tunnel = null;
let restarting = false;

async function startTunnel() {
  try {
    tunnel = await localtunnel({ port, subdomain });
    console.log(`localtunnel running at ${tunnel.url} -> http://localhost:${port}`);

    tunnel.on('close', () => {
      console.warn('localtunnel closed; attempting to reconnect in 1s');
      if (restarting) return;
      restarting = true;
      setTimeout(() => { restarting = false; startTunnel(); }, 1000);
    });
  } catch (err) {
    console.error('localtunnel start error:', err && err.message ? err.message : err);
    setTimeout(startTunnel, 2000);
  }
}

process.on('SIGINT', async () => {
  console.log('Received SIGINT, closing tunnel...');
  try {
    if (tunnel) await tunnel.close();
  } catch (e) {}
  process.exit(0);
});

startTunnel();
