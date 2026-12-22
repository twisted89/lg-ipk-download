#!/usr/bin/env node
// ro-exchange.js -- fetch an app's content encryption key (CEK) from an LG TV.
//
// Uses the ncg-cli binary for all NCG operations (works on Node 0.12).
// The whole RO exchange stays in one ncg-cli process: the DH private key
// used to decrypt the RO response lives in memory only.
//
// Steps:
//   1. SDX service-request headers (luna) -- in memory only
//   2. RightSessionID + RightObjectURL via SDX send (sdp_apps_secure),
//      exactly as securitymanager's SM_APPDRM_LM_InstallRO does:
//      luna://com.webos.service.sdx/send with a relative applicense URL;
//      SDX resolves the host and /rest/appstore/vX.Y path itself
//   3. ncg-cli exchange (libncg_agent.so, MAC, secret dir, sid):
//      REQ body on stdout -> HTTP POST to the RO URL -> response on stdin
//      -> save -> in-memory license list (CEK), plus optional
//      --verify-file check against the picked NCG file
//
// usage: lg-ipk fetch-cek --app-id com.disney.disneyplus-prod --ipk <file>.ipk
//        [--tv <profile>] [--so-path /usr/lib/libncg_agent.so.1]
//        [--secret-dir <dir>] [--cli <path>] [--verify-file <path>]

'use strict';

var fs = require('fs');
var path = require('path');
var http = require('http');
var https = require('https');
var spawn = require('child_process').spawn;
var openPrivateHandle = require('./anon-bus.js').openPrivateHandle;

// The CA list built into old TV Node.js releases (webOS 4: 0.12) predates
// the roots LG's servers use now. Verify against the TV's own CA store
// instead (same workaround as download-ipk.js).
function systemCAs() {
  if (Number(process.versions.node.split('.')[0]) >= 8) return undefined;
  var directory = '/etc/ssl/certs';
  var pattern = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g;
  var seen = {};
  var names;
  try { names = fs.readdirSync(directory); } catch (error) { return undefined; }
  names.forEach(function (name) {
    try {
      (fs.readFileSync(path.join(directory, name), 'utf8').match(pattern) || [])
        .forEach(function (certificate) { seen[certificate] = true; });
    } catch (error) {
      // Skip directories and dangling links.
    }
  });
  var certificates = Object.keys(seen);
  return certificates.length ? certificates : undefined;
}

var trustedCAs = systemCAs();

var NCG_CLI = '/tmp/ncgrow/ncg-cli';
var NCG_FALLBACK = ['/usr/lib/libncg_agent.so.1', '/usr/lib/libncg_agent.so'];

var args = {};
for (var i = 2; i < process.argv.length; i += 2) {
  args[process.argv[i]] = process.argv[i + 1];
}

var APP_ID = args['--app-id'] || '';
var APP_VERSION = args['--version'] || '';
var API_VERSION = args['--api-version'] || '10.0.0';
var COUNTRY = args['--country'] || '';
var SID = args['--sid'] || '';
var RO_URL = args['--ro-url'] || '';
var SO_PATH = args['--so-path'] || '';
var DEVICE_ID = args['--device-id'] || '';
var SECRET_DIR = args['--secret-dir'] || '/tmp/ncg';
var VERIFY_FILE = args['--verify-file'] || '';
if (args['--cli']) NCG_CLI = args['--cli'];

var APP_INFO = { sid: SID, roUrl: RO_URL };

function fail(stage, error) {
  console.log(JSON.stringify({ ok: false, stage: stage, error: String(error) }));
  process.exit(1);
}

function pickSoPath() {
  if (SO_PATH) return SO_PATH;
  for (var i = 0; i < NCG_FALLBACK.length; i += 1) {
    try {
      fs.accessSync(NCG_FALLBACK[i], fs.F_OK);
      return NCG_FALLBACK[i];
    } catch (error) { /* try the next candidate */ }
  }
  return NCG_FALLBACK[0];
}

function sdxHeaders(response) {
  var headers = {};
  var src = (response.header && typeof response.header === 'object') ? response.header : response;
  Object.keys(src).forEach(function (key) {
    if (key !== 'returnValue' && key !== 'header' && key !== 'HOST') {
      headers[key] = String(src[key]);
    }
  });
  return headers;
}

function callLunaRaw(handle, uri, payload, timeoutMs, callback) {
  var done = false;
  var timer;
  var finish = function (error, response) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    callback(error, response);
  };
  var call;
  try {
    call = handle.call(uri, JSON.stringify(payload || {}));
  } catch (error) {
    finish(error);
    return;
  }
  call.on('response', function (message) {
    var response;
    try {
      response = JSON.parse(message.payload());
    } catch (error2) {
      finish(new Error('invalid JSON from ' + uri));
      return;
    }
    finish(null, response);
  });
  call.on('error', function (error) {
    finish(new Error(String(error && error.message || error)));
  });
  timer = setTimeout(function () { finish(new Error('luna timeout')); }, timeoutMs);
}

function requestHttp(hostname, port, requestPath, headers, method, body, useTls, callback) {
  // Node < 14.21 (webOS 4 / API 1/2) has a bug where absolute URI
  // in request options breaks proxy support. Relative URIs only
  // work (see http.request issue #14411 on the Node repo).
  var options = {
    host: hostname,
    port: port,
    path: requestPath,
    method: method,
    headers: headers
  };
  if (useTls) options.ca = trustedCAs;
  var request = (useTls ? https : http).request(options, function (response) {
    var chunks = [];
    response.on('data', function (chunk) { chunks.push(chunk); });
    response.on('end', function () {
      callback(null, {
        statusCode: response.statusCode,
        body: Buffer.concat(chunks).toString('utf8')
      });
    });
  });
  request.on('error', function (error) { callback(error); });
  // Fail fast instead of hanging until the exchange timeout.
  if (request.setTimeout) {
    request.setTimeout(30000, function () {
      var error = new Error('HTTP request to ' + hostname + ' timed out');
      request.abort();
      callback(error);
    });
  }
  if (body) request.end(body);
  else request.end();
}

function fetchApplicense(handle, callback) {
  if (APP_INFO.sid && APP_INFO.roUrl) {
    callback(null);
    return;
  }
  // securitymanager SM_APPDRM_LM_InstallRO builds only the relative path;
  // xpa_sdx_reqSandToSdp sends it through luna://com.webos.service.sdx/send
  // with serviceName/methodType/headerType below. dev_usb_flag is "Y"/"N"
  // (USB app test flag); a normally installed app is "N". The version
  // parameter is present only when the app version is known.
  var url = 'applicense/applicenseurl?app_id=' + encodeURIComponent(APP_ID) +
    '&dev_usb_flag=N';
  if (APP_VERSION) url += '&version=' + encodeURIComponent(APP_VERSION);
  var payload = {
    serviceName: 'sdp_apps_secure',
    url: url,
    methodType: 'REQ_SSL_GET_METHOD',
    headerType: 'REQ_OPT_HEADER_USER'
  };
  callLunaRaw(handle, 'luna://com.webos.service.sdx/send', payload, 60000, function (error, response) {
    if (error) { callback(error); return; }
    if (!response || response.returnValue !== true) {
      callback(new Error('applicense SDX send failed: ' + JSON.stringify(response || {}).slice(0, 200)));
      return;
    }
    // serverResponse arrives as an object via palmbus; accept the
    // JSON-string form too (what securitymanager's LSMessage payload has).
    var inner = null;
    if (typeof response.serverResponse === 'string') {
      try { inner = JSON.parse(response.serverResponse); } catch (error2) {
        callback(new Error('applicense SDX returned invalid serverResponse JSON'));
        return;
      }
    } else if (response.serverResponse && typeof response.serverResponse === 'object') {
      inner = response.serverResponse;
    }
    if (!inner) {
      callback(new Error('applicense SDX response has no serverResponse'));
      return;
    }
    if (inner.code && String(inner.code) !== '200') {
      callback(new Error('applicense SDX server returned code ' + inner.code + (inner.message ? ' (' + inner.message + ')' : '')));
      return;
    }
    var body = (inner && typeof inner.response === 'string') ? inner.response :
      (inner && inner.response ? JSON.stringify(inner.response) : '');
    var j = null;
    try { j = JSON.parse(body); } catch (error3) {
      callback(new Error('applicense returned invalid JSON'));
      return;
    }
    if (j.error && j.error.code === 'ERR.401') {
      callback(new Error('applicense: user authentication is missed (ERR.401)'));
      return;
    }
    // secureURL is a JSON-encoded string holding RightObjectURL/RightSessionID.
    var sec = {};
    if (typeof j.secureURL === 'string') {
      try { sec = JSON.parse(j.secureURL); } catch (error4) {
        callback(new Error('applicense returned invalid secureURL JSON'));
        return;
      }
    } else if (j.secureURL && typeof j.secureURL === 'object') {
      sec = j.secureURL;
    }
    var sid = sec.RightSessionID || sec.rightSessionID || '';
    var ro = sec.RightObjectURL || sec.rightObjectURL || '';
    if (APP_INFO.sid && !sid) sid = APP_INFO.sid;
    if (APP_INFO.roUrl && !ro) ro = APP_INFO.roUrl;
    if (sid && ro) {
      APP_INFO = { sid: sid, roUrl: ro };
      callback(null);
      return;
    }
    callback(new Error('no RightSessionID/RightObjectURL for ' + APP_ID));
  });
}

function postRo(sdx, body, callback) {
  var schemeMatch = /^(https?):\/\/(.+)$/i.exec(APP_INFO.roUrl);
  if (!schemeMatch) {
    return callback(new Error('invalid RO URL scheme'));
  }
  var useTls = schemeMatch[1].toLowerCase() === 'https';
  var hostPart = schemeMatch[2].split('/');
  var hostname = hostPart[0];
  var requestPath = '/' + hostPart.slice(1).join('/');
  var requestHeaders = {};
  Object.keys(sdx).forEach(function (key) { requestHeaders[key] = sdx[key]; });
  requestHeaders['Host'] = hostname;
  requestHeaders['Content-Type'] = 'application/x-www-form-urlencoded; charset=utf-8';
  // Node 0.12 does not always add Content-Length for request.end(body);
  // without it the IIS license server waits for more body and hangs.
  requestHeaders['Content-Length'] = String(Buffer.byteLength(body));
  requestHeaders['Connection'] = 'close';
  requestHttp(hostname, useTls ? 443 : 80, requestPath, requestHeaders, 'POST', body, useTls, function (error, result) {
    if (error) return callback(error);
    if (result.statusCode !== 200) {
      return callback(new Error('RO POST status ' + result.statusCode));
    }
    callback(null, result.body);
  });
}

function readMac() {
  var ifaces = ['eth0', 'eth1'];
  for (var i = 0; i < ifaces.length; i += 1) {
    try {
      var mac = fs.readFileSync('/sys/class/net/' + ifaces[i] + '/address', 'utf8').trim();
      if (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac) && mac !== '00:00:00:00:00:00') {
        return mac;
      }
    } catch (error) { /* try the next interface */ }
  }
  return '';
}

// Run one full exchange in a single ncg-cli process:
//   spawn -> read "REQ <len>\n" + <len> bytes -> POST -> response on stdin
//   -> read the trailing JSON line.
// callback(error, result) where result is the CLI's parsed JSON.
function runExchange(so, mac, headers, callback) {
  var cliArgs = ['exchange', so, mac, SECRET_DIR, APP_INFO.sid];
  if (VERIFY_FILE) cliArgs.push('--verify-file', VERIFY_FILE);
  var child;
  try {
    child = spawn(NCG_CLI, cliArgs, { stdio: ['pipe', 'pipe', 'inherit'] });
  } catch (error) {
    return callback(new Error('spawn ' + NCG_CLI + ' failed: ' + error.message));
  }

  var done = false;
  var timer = setTimeout(function () {
    try { child.kill(); } catch (error) { /* already gone */ }
    finish(new Error('ncg-cli exchange timed out'));
  }, 60000);
  var finish = function (error, result) {
    if (done) return;
    done = true;
    clearTimeout(timer);
    callback(error, result);
  };

  var chunks = [];
  var headerParsed = false;
  var headerEnd = -1;
  var reqLen = -1;
  var posted = false;
  var scanPos = 0;

  function maybePost() {
    if (posted) return;
    var buf = Buffer.concat(chunks);
    if (!headerParsed) {
      // NCG_EnableLog(1) makes the agent print log lines to stdout ahead of
      // the REQ header, and some log lines end without a newline (e.g.
      // "...MakeRORequestMsg..."), gluing the header onto a log line.
      // Search for the "REQ <len>\n" token anywhere, not at a line start.
      for (var i = scanPos; i + 4 <= buf.length; i += 1) {
        if (buf[i] === 82 && buf[i + 1] === 69 && buf[i + 2] === 81 && buf[i + 3] === 32) {
          var j = i + 4;
          var digits = '';
          while (j < buf.length && buf[j] >= 48 && buf[j] <= 57) {
            digits += String.fromCharCode(buf[j]);
            j += 1;
          }
          if (digits.length === 0) { scanPos = i + 1; break; }
          if (j >= buf.length) return; // wait for the terminating newline
          if (buf[j] !== 10) { scanPos = i + 1; break; }
          headerParsed = true;
          reqLen = parseInt(digits, 10);
          headerEnd = j + 1;
          scanPos = headerEnd;
          break;
        }
      }
      if (!headerParsed) {
        // Keep only a short tail so a "REQ " split across chunks is found.
        scanPos = Math.max(0, buf.length - 8);
        return;
      }
    }
    if (buf.length < headerEnd + reqLen) return; // body not fully arrived yet
    posted = true;
    var body = buf.slice(headerEnd, headerEnd + reqLen).toString('utf8');
    postRo(headers, body, function (postError, resp) {
      if (postError) {
        try { child.stdin.end(); } catch (error) { /* ignore */ }
        return finish(postError);
      }
      try {
        child.stdin.write(resp);
        child.stdin.end();
      } catch (error) {
        return finish(new Error('writing RO response to ncg-cli failed: ' + error.message));
      }
    });
  }

  child.stdout.on('data', function (chunk) {
    chunks.push(chunk);
    maybePost();
  });
  child.on('error', function (error) {
    finish(new Error('ncg-cli failed to start: ' + error.message));
  });
  child.on('close', function (code) {
    if (done) return;
    if (!headerParsed) {
      return finish(new Error('ncg-cli exited (' + code + ') before sending a REQ body'));
    }
    var buf = Buffer.concat(chunks);
    // The JSON result follows the REQ header + body on stdout. It spans
    // several lines (the CEK array is printed with puts("]")), so extract
    // the whole "{...}" span rather than parsing line by line.
    var start = headerEnd + reqLen;
    var tail = buf.slice(start).toString('utf8');
    var doc = null;
    var open = tail.indexOf('{');
    if (open >= 0) {
      for (var end = tail.lastIndexOf('}'); end > open; end = tail.lastIndexOf('}', end - 1)) {
        try { doc = JSON.parse(tail.slice(open, end + 1)); break; }
        catch (error) { /* try a shorter span */ }
      }
    }
    if (!doc) {
      return finish(new Error('ncg-cli exited (' + code + ') without a JSON result'));
    }
    finish(null, doc);
  });
}

function main() {
  var handle;
  try {
    handle = openPrivateHandle();
  } catch (error) {
    fail('sdx', error.message);
  }

  callLunaRaw(handle, 'luna://com.webos.service.sdx/getHttpHeaderForServiceRequest', {}, 10000, function (sdxError, sdx) {
    if (sdxError) fail('sdx', sdxError.message);
    var headers = sdxHeaders(sdx);
    if (!headers['X-Device-Model']) {
      fail('sdx', 'SDX response is missing X-Device-Model');
    }
    if (!COUNTRY && (!sdx.HOST || !/^[A-Za-z0-9.-]+$/.test(sdx.HOST))) {
      fail('sdx', 'SDX returned an invalid host (pass --country)');
    }

    fetchApplicense(handle, function (appError) {
      if (appError) fail('applicense', appError.message);
      var mac = DEVICE_ID || readMac();
      if (!mac) fail('device-id', 'could not read the TV MAC');
      var so = pickSoPath();

      runExchange(so, mac, headers, function (exchangeError, doc) {
        if (exchangeError) {
          var stage = /ncg-cli exited/.test(exchangeError.message) ? 'exchange' :
            /timed out/.test(exchangeError.message) ? 'exchange' :
            /RO POST|invalid RO URL/.test(exchangeError.message) ? 'ro-post' : 'exchange';
          fail(stage, exchangeError.message);
        }
        if (doc.initRc !== 0) {
          fail('init', 'NCG_Init rc=' + doc.initRc + ' (so=' + so + ')');
        }
        var saveRc = parseInt(doc.saveRc, 16);
        // 0xF0000422: license accepted, DB save refused by design
        if (saveRc !== 0 && saveRc !== 0xF0000422) {
          fail('save', 'NCG_SaveROResponseMsg rc=' + doc.saveRc);
        }
        var licenses = doc.licenses || [];
        if (!licenses.length) {
          fail('cek', 'no license in memory after save');
        }
        var cek = licenses[0];
        console.log(JSON.stringify({
          ok: true,
          appId: APP_ID,
          appVersion: APP_VERSION,
          sid: APP_INFO.sid,
          roUrl: APP_INFO.roUrl,
          soPath: so,
          deviceId: mac,
          initRc: doc.initRc,
          saveRc: saveRc,
          verified: doc.verified === true,
          cek: { cid: cek.cid, b64: cek.cekB64 },
          licenses: licenses
        }));
        process.exit(0);
      });
    });
  });
}

main();
