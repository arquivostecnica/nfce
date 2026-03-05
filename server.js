// npm install express node-forge
const express = require('express');
const https = require('https');
const forge = require('node-forge');

const app = express();
app.use(express.json({ limit: '5mb' }));

const PROXY_SECRET = process.env.PROXY_SECRET;
const PORT = process.env.PORT || 3000;

if (!PROXY_SECRET) { console.error('PROXY_SECRET não definido'); process.exit(1); }

app.use((req, res, next) => {
  if (req.headers['x-proxy-secret'] !== PROXY_SECRET) return res.status(401).json({ error: 'Não autorizado' });
  next();
});

function loadPkcs12(pfxBase64, password) {
  const pfx = forge.pkcs12.pkcs12FromAsn1(forge.asn1.fromDer(forge.util.decode64(pfxBase64)), password);
  let keyPem = null; const certs = [];
  for (const sc of pfx.safeContents) for (const bag of sc.safeBags) {
    if (bag.type === forge.pki.oids.pkcs8ShroudedKeyBag || bag.type === forge.pki.oids.keyBag) keyPem = forge.pki.privateKeyToPem(bag.key);
    if (bag.type === forge.pki.oids.certBag && bag.cert) certs.push(bag.cert);
  }
  const privN = forge.pki.privateKeyFromPem(keyPem).n.toString(16);
  const leaf = certs.find(c => c.publicKey?.n?.toString(16) === privN) || certs[0];
  return { certPem: forge.pki.certificateToPem(leaf), keyPem };
}

function soapRequest(wsUrl, soapAction, soapBody, certPem, keyPem) {
  return new Promise((resolve, reject) => {
    const url = new URL(wsUrl);
    const req = https.request({
      hostname: url.hostname, port: url.port || 443, path: url.pathname,
      method: 'POST', cert: certPem, key: keyPem, rejectUnauthorized: false,
      headers: { 'Content-Type': 'application/soap+xml; charset=utf-8', 'SOAPAction': `"${soapAction}"`, 'Content-Length': Buffer.byteLength(soapBody, 'utf8'), 'Connection': 'close' }
    }, res => { let d = ''; res.on('data', c => d += c); res.on('end', () => resolve(d)); });
    req.on('error', reject); req.write(soapBody, 'utf8'); req.end();
  });
}

app.post('/', async (req, res) => {
  const { wsUrl, soapAction, soapBody, certBase64, certPassword } = req.body;
  if (!wsUrl || !soapAction || !soapBody || !certBase64 || !certPassword)
    return res.status(400).json({ error: 'Campos obrigatórios ausentes' });
  try {
    const { certPem, keyPem } = loadPkcs12(certBase64, certPassword);
    const xmlResponse = await soapRequest(wsUrl, soapAction, soapBody, certPem, keyPem);
    res.json({ success: true, xmlResponse });
  } catch (err) { res.status(500).json({ success: false, error: err.message }); }
});

app.get('/health', (req, res) => res.json({ status: 'ok' }));
app.listen(PORT, () => console.log(`Proxy SEFAZ rodando na porta ${PORT}`));
