const HTTP_STATUS_INVALID = -1;
const HTTP_STATUS_CONNECTED = 0;
const HTTP_STATUS_WAITRESPONSE = 1;
const HTTP_STATUS_FORWARDING = 2;
let httpStatus = HTTP_STATUS_INVALID;

function createVerify(address) {
  let index = 0;
  for (let i = 0; i < address.length; i++) {
    index = (Math.imul(index, 1318293) & 0x7FFFFFFF) + address.charCodeAt(i);
  }
  return index & 0x7FFFFFFF;
}

function isHttp200(data) {
  if (!data) return false;
  if (typeof data === 'string') return /^HTTP\/1\.[01] 200\b/.test(data);
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  return bytes.length >= 12 && bytes[9] === 50 && bytes[10] === 48 && bytes[11] === 48;
}

function _writeHttpHeader() {
  const conHost = $session.conHost;
  const conPort = $session.conPort;
  const verify = createVerify(conHost);
  const header = `CONNECT ${conHost}:${conPort}@ltetp.tv189.com:443 HTTP/1.1\r\nHost: ${conHost}:${conPort}\r\nX-T5-Auth: ${verify}\r\nProxy-Connection: keep-alive\r\n\r\n`;
  $tunnel.write($session, header);
}

function tunnelDidConnected() {
  if (!$session.proxy.isTLS) {
    _writeHttpHeader();
    httpStatus = HTTP_STATUS_CONNECTED;
  }
  return true;
}

function tunnelTLSFinished() {
  _writeHttpHeader();
  httpStatus = HTTP_STATUS_CONNECTED;
  return true;
}

function tunnelDidRead(data) {
  if (httpStatus === HTTP_STATUS_WAITRESPONSE) {
    if (!isHttp200(data)) {
      httpStatus = HTTP_STATUS_INVALID;
      $tunnel.close?.($session);
      return null;
    }
    httpStatus = HTTP_STATUS_FORWARDING;
    $tunnel.established($session);
    return null;
  }
  if (httpStatus === HTTP_STATUS_FORWARDING) {
    return data;
  }
  return null;
}

function tunnelDidWrite() {
  if (httpStatus === HTTP_STATUS_CONNECTED) {
    httpStatus = HTTP_STATUS_WAITRESPONSE;
    $tunnel.readTo($session, '\x0D\x0A\x0D\x0A');
    return false;
  }
  return true;
}

function tunnelDidClose() {
  return true;
}