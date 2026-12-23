/*
    WID-SEC-2026-5153 - Node.js: Mehrere Schwachstellen
    Diagnose-Regeln (defensiv), Stand 2026-12-23

    PRODUKTIONSFASSUNG: nur Dateien, keine Speicherabbilder.
    Prozessspeicher und Dump-Dateien sind per globaler Regel ausgeschlossen.
    Nicht zusammen mit der Vollfassung laden (gleiche Regelnamen).

    Behoben in: Node.js 22.24.0 / 24.24.0 / 26.15.0
    Quellen:
      https://wid.cert-bund.de/portal/wid/securityadvisory?name=WID-SEC-2026-5153
      https://nodejs.org/en/blog/vulnerability/december-2026-security-releases

    Kategorien (meta.category):
      inventory  Node.js-Laufzeit: verwundbar / gepatcht
      exposure   Anwendungscode nutzt eine betroffene Funktion (Review noetig)
      artifact   Datei/Log enthaelt ein zum Fehlerbild passendes Artefakt

    Ein Treffer ist KEIN Nachweis einer Ausnutzung.
*/

// ===========================================================================
// 0. AUSSCHLUSS - gilt fuer alle Regeln dieser Datei
// ===========================================================================

global private rule _No_Memory_Images
{
    strings:
        $heap = /\{"snapshot":\s{0,4}\{"meta":/ ascii
    condition:
        filesize > 0 and                                          // nie wahr bei Prozess-Scans (PID)
        not $heap at 0 and                                        // V8-Heap-Snapshot
        uint32(0) != 0x504D444D and                               // Windows-Minidump (MDMP)
        uint32(0) != 0x45474150 and                               // Windows-Kerneldump (PAGE)
        not (uint32(0) == 0x464C457F and uint16(16) == 4) and     // ELF-Core-Dump
        not (uint32(0) == 0xFEEDFACF and uint32(12) == 4)         // Mach-O-Core-Dump
}

// ===========================================================================
// 1. INVENTORY - Node.js-Laufzeit (node, node.exe, libnode.*, gebuendelte Apps)
// ===========================================================================

private rule _NodeJS_Runtime
{
    strings:
        // Node bettet den Quelltext seiner JS-Module in das Binary ein
        $js1 = "function onServerSocketSecure" ascii wide
        $js2 = "exports.checkServerIdentity = function" ascii wide
        $abi = "NODE_MODULE_VERSION" ascii
    condition:
        all of them
}

private rule _NodeJS_Fix_Dec2026
{
    strings:
        // Nur im gefixten Code vorhanden (geprueft: 22.24.0, 24.24.0, 26.15.0)
        $fix1 = "nodejs:tls:server-session:2" ascii wide   // CVE-2026-143947
        $fix2 = "hostnameIP = unbracketed" ascii wide      // CVE-2026-143943
    condition:
        all of them
}

rule WID_SEC_2026_5153_NodeJS_Runtime_Vulnerable
{
    meta:
        description = "Node.js-Laufzeit ohne die Sicherheitsfixes vom Dezember 2026"
        category    = "inventory"
        severity    = "high"
        confidence  = "high"
        reference   = "WID-SEC-2026-5153"
        action      = "Update auf >= 22.24.0, 24.24.0 oder 26.15.0; EOL-Linien ersetzen"
    strings:
        // nur zur Anzeige der Version (yara -s)
        $version = /\x00v(16|17|18|19|20|21|22|23|24|25|26|27)\.[0-9]{1,2}\.[0-9]{1,2}[\x00\-]/ ascii
    condition:
        _NodeJS_Runtime and not _NodeJS_Fix_Dec2026 and #version >= 0
}

rule WID_SEC_2026_5153_NodeJS_Runtime_Fixed
{
    meta:
        description = "Node.js-Laufzeit mit den Fixes vom Dezember 2026 (auch Backports)"
        category    = "inventory"
        severity    = "info"
        confidence  = "high"
        reference   = "WID-SEC-2026-5153"
    strings:
        $version = /\x00v(16|17|18|19|20|21|22|23|24|25|26|27)\.[0-9]{1,2}\.[0-9]{1,2}[\x00\-]/ ascii
    condition:
        _NodeJS_Runtime and _NodeJS_Fix_Dec2026 and #version >= 0
}

// ===========================================================================
// 2. ARTIFACT - Dateien, Logs, Request-Bodies
// ===========================================================================

rule WID_SEC_2026_5153_PEM_Public_Key_Encrypted_Header
{
    meta:
        description = "Oeffentlicher Schluessel/Zertifikat mit Proc-Type/DEK-Info; blockiert ungepatchtes Node.js"
        category    = "artifact"
        severity    = "high"
        confidence  = "high"
        cve         = "CVE-2026-143948"
        note        = "Bei oeffentlichen Schluesseln unueblich. Auch JSON-escaped (\\n) erfasst."
    strings:
        $pem = /-----BEGIN (RSA PUBLIC KEY|PUBLIC KEY|CERTIFICATE|X509 CERTIFICATE|TRUSTED CERTIFICATE)-----[ \t]{0,8}(\r?\n|(\\r)?\\n)[ \t]{0,8}Proc-Type:[ \t]{0,8}4,[ \t]{0,8}ENCRYPTED[ \t]{0,8}(\r?\n|(\\r)?\\n)[ \t]{0,8}DEK-Info:/ ascii wide
    condition:
        $pem
}

rule WID_SEC_2026_5153_PEM_Passphrase_Prompt_In_Log
{
    meta:
        description = "OpenSSL-Passphrase-Prompt zusammen mit Node.js-Spuren in einer Logdatei"
        category    = "artifact"
        severity    = "medium"
        confidence  = "low"
        cve         = "CVE-2026-143948"
        note        = "Auch bei legitimen verschluesselten privaten Schluesseln moeglich"
    strings:
        $prompt = "Enter PEM pass phrase:" ascii wide
        $n1 = "node:internal/" ascii wide
        $n2 = "node:events" ascii wide
        $n3 = "Node.js v" ascii wide
        $n4 = "(node:" ascii wide
    condition:
        $prompt and any of ($n*) and not _NodeJS_Runtime and
        uint32(0) != 0x464C457F and uint16(0) != 0x5A4D and filesize < 200MB
}

rule WID_SEC_2026_5153_Cert_Bracketed_IPv6_DNS_SAN_DER
{
    meta:
        description = "X.509 (DER) mit geklammertem IPv6-Literal als dNSName, z. B. DNS:[::1]"
        category    = "artifact"
        severity    = "high"
        confidence  = "high"
        cve         = "CVE-2026-143943"
    strings:
        $san_oid = { 06 03 55 1D 11 }
        // GeneralName [2] dNSName, Laenge 4..47, "[" IPv6 "]"
        $dns = /\x82[\x04-\x2f]\[[0-9a-fA-F:.]{2,45}\]/
    condition:
        filesize < 1MB and $san_oid and
        for any i in (1..#dns) : (
            uint8(@dns[i] + 1) == !dns[i] - 2 and
            for any j in (1..#san_oid) : (
                @dns[i] > @san_oid[j] and @dns[i] - @san_oid[j] < 4096
            )
        )
}

rule WID_SEC_2026_5153_Cert_Bracketed_IPv6_DNS_SAN_PEM
{
    meta:
        description = "PEM-Zertifikat mit Base64-Fragment eines geklammerten IPv6-Literals"
        category    = "artifact"
        severity    = "medium"
        confidence  = "low"
        cve         = "CVE-2026-143943"
        note        = "Zeilenumbrueche koennen Treffer verhindern. Sicher: nach DER wandeln und DER-Regel nutzen."
    strings:
        $pem = "-----BEGIN CERTIFICATE-----" ascii
        $b1 = "[::1]" base64
        $b2 = "[fe80:" base64
        $b3 = "[fd00:" base64
        $b4 = "[2001:" base64
    condition:
        filesize < 1MB and $pem and any of ($b*)
}

rule WID_SEC_2026_5153_Proxy_Credentials_In_Log
{
    meta:
        description = "Node.js-Proxy-Fehlermeldung mit wahrscheinlich unredigierten Zugangsdaten"
        category    = "artifact"
        severity    = "high"
        confidence  = "medium"
        cve         = "CVE-2026-144275, CVE-2026-123871"
        action      = "Proxy-Zugangsdaten rotieren, Logs bereinigen"
    strings:
        // user:pass@ in derselben Zeile; die redigierte Form "[redacted]@" passt nicht
        $leak = /ERR_PROXY_(INVALID_CONFIG|TUNNEL)[^\r\n]{0,300}[^\s:@\/\[\]'"]{1,64}:[^\s@\[\]'"]{1,128}@[A-Za-z0-9]/ ascii wide
    condition:
        $leak and not _NodeJS_Runtime
}

// ===========================================================================
// 3. EXPOSURE - Anwendungscode (js/cjs/mjs/ts). Heuristik fuer das Code-Review
// ===========================================================================

private rule _JS_Source
{
    strings:
        $r = /\brequire\s{0,4}\(\s{0,4}['"`]/ ascii
        $i = /\bimport\s[^;]{0,300}['"]/ ascii
        $e = "module.exports" ascii
    condition:
        filesize < 10MB and any of them and
        uint32(0) != 0x464C457F and uint16(0) != 0x5A4D and
        uint32(0) != 0xFEEDFACF and not _NodeJS_Runtime
}

rule WID_SEC_2026_5153_Code_HTTP2_File_Response
{
    meta:
        description = "HTTP/2-Dateiantwort: Absturz durch Stream-Reset moeglich (Use-after-free)"
        category    = "exposure"
        severity    = "high"
        confidence  = "medium"
        cve         = "CVE-2026-143941"
        note        = "Advisory nennt respondWithFD(); respondWithFile() nutzt intern denselben Pfad."
    strings:
        $fd   = /\.respondWithFD\s{0,4}\(/ ascii
        $file = /\.respondWithFile\s{0,4}\(/ ascii
    condition:
        _JS_Source and any of them
}

rule WID_SEC_2026_5153_Code_HTTP2_Endpoint
{
    meta:
        description = "HTTP/2-Server oder -Client: Ressourcenerschoepfung moeglich"
        category    = "exposure"
        severity    = "medium"
        confidence  = "medium"
        cve         = "CVE-2026-143884, CVE-2026-143936"
    strings:
        $mod = /['"](node:)?http2['"]/ ascii
        $use = /\b(createServer|createSecureServer|connect)\s{0,4}\(/ ascii
    condition:
        _JS_Source and all of them
}

rule WID_SEC_2026_5153_Code_TLS_Optional_Client_Cert
{
    meta:
        description = "requestCert mit rejectUnauthorized:false und Pruefung von authorized"
        category    = "exposure"
        severity    = "high"
        confidence  = "medium"
        cve         = "CVE-2026-143942"
    strings:
        $req  = /\brequestCert['"]?\s{0,4}:\s{0,4}(true|!0)/ ascii
        $rej  = /\brejectUnauthorized['"]?\s{0,4}:\s{0,4}(false|!1)/ ascii
        $auth = /\.authorized\b/ ascii
    condition:
        _JS_Source and all of them
}

rule WID_SEC_2026_5153_Code_TLS_SNI_Context
{
    meta:
        description = "SNI-Kontext mit leerer CA-Liste oder CRL: mTLS-Pruefung kann umgangen werden"
        category    = "exposure"
        severity    = "medium"
        confidence  = "medium"
        cve         = "CVE-2026-143938, CVE-2026-143940"
        note        = "Betroffen sind Kontexte ohne eigenes Serverzertifikat"
    strings:
        $ca  = /\.addContext\s{0,4}\([^;]{0,400}\bca['"]?\s{0,4}:\s{0,4}\[\s{0,4}\]/ ascii
        $crl = /\.addContext\s{0,4}\([^;]{0,400}\bcrl\b/ ascii
    condition:
        _JS_Source and any of them
}

rule WID_SEC_2026_5153_Code_TLS_External_Session_Cache
{
    meta:
        description = "Externer TLS-Session-Cache mit mehreren SNI-Kontexten"
        category    = "exposure"
        severity    = "medium"
        confidence  = "medium"
        cve         = "CVE-2026-143947"
    strings:
        $new = /['"]newSession['"]/ ascii
        $res = /['"]resumeSession['"]/ ascii
        $ctx = /\.addContext\s{0,4}\(/ ascii
    condition:
        _JS_Source and all of them
}

rule WID_SEC_2026_5153_Code_TLS_PSK_Shared_Context
{
    meta:
        description = "TLSSocket mit pskCallback und SecureContext, aber ohne sessionIdContext"
        category    = "exposure"
        severity    = "medium"
        confidence  = "low"
        cve         = "CVE-2026-143937"
    strings:
        $sock = /\bnew\s{1,4}([A-Za-z_$][A-Za-z0-9_$]{0,30}\.)?TLSSocket\s{0,4}\(/ ascii
        $psk  = /\bpskCallback\b/ ascii
        $ctx  = /\bsecureContext\b/ ascii
        $sid  = /\bsessionIdContext\b/ ascii
    condition:
        _JS_Source and $sock and $psk and $ctx and not $sid
}

rule WID_SEC_2026_5153_Code_TLS_Client_Session_Reuse
{
    meta:
        description = "TLS-Client mit abgeschalteter Pruefung und Session-Wiederverwendung"
        category    = "exposure"
        severity    = "medium"
        confidence  = "low"
        cve         = "CVE-2026-144277"
    strings:
        $con  = /\btls\.connect\s{0,4}\(/ ascii
        $rej  = /\brejectUnauthorized['"]?\s{0,4}:\s{0,4}(false|!1)/ ascii
        $ses1 = /\.getSession\s{0,4}\(/ ascii
        $ses2 = /\.(on|once)\s{0,4}\(\s{0,4}['"]session['"]/ ascii
    condition:
        _JS_Source and $con and $rej and any of ($ses*)
}

rule WID_SEC_2026_5153_Code_HTTP_Request_CheckServerIdentity
{
    meta:
        description = "http.request() mit https-Agent und eigenem checkServerIdentity (Pinning)"
        category    = "exposure"
        severity    = "medium"
        confidence  = "medium"
        cve         = "CVE-2026-144276"
    strings:
        $req   = /\bhttp\.(request|get)\s{0,4}\(/ ascii
        $proto = /\bprotocol['"]?\s{0,4}:\s{0,4}['"]https:['"]/ ascii
        $check = /\bcheckServerIdentity\b/ ascii
    condition:
        _JS_Source and all of them
}

rule WID_SEC_2026_5153_Code_SecureConnection_Destroy
{
    meta:
        description = "Client-Ablehnung per destroy() im secureConnection-Listener ist unwirksam"
        category    = "exposure"
        severity    = "medium"
        confidence  = "medium"
        cve         = "CVE-2026-144283"
    strings:
        $l = /['"]secureConnection['"][^\x00]{0,800}\.destroy\s{0,4}\(/ ascii
    condition:
        _JS_Source and $l
}

rule WID_SEC_2026_5153_Code_BlockList_Worker_Transfer
{
    meta:
        description = "net.Server mit blockList und Uebergabe an Worker: Sperrliste geht verloren"
        category    = "exposure"
        severity    = "medium"
        confidence  = "low"
        cve         = "CVE-2026-143949"
    strings:
        $bl   = /\bblockList\b/ ascii
        $srv  = /\bcreateServer\s{0,4}\(|\bnew\s{1,4}(net\.)?Server\s{0,4}\(/ ascii
        $post = /\.postMessage\s{0,4}\([^;]{0,400}\[/ ascii
    condition:
        _JS_Source and all of them
}

rule WID_SEC_2026_5153_Code_Public_Key_Parsing
{
    meta:
        description = "Verarbeitet oeffentliche Schluessel; kritisch bei nicht vertrauenswuerdiger Eingabe"
        category    = "exposure"
        severity    = "low"
        confidence  = "low"
        cve         = "CVE-2026-143948"
    strings:
        $mod = /['"](node:)?crypto['"]/ ascii
        $f1  = /\b(createPublicKey|publicEncrypt|publicDecrypt|encapsulate)\s{0,4}\(/ ascii
        $f2  = /\bcreateVerify\s{0,4}\(/ ascii
        $f3  = /\bcrypto\.verify\s{0,4}\(/ ascii
    condition:
        _JS_Source and $mod and any of ($f*)
}

rule WID_SEC_2026_5153_Config_Permission_Model
{
    meta:
        description = "Node.js Permission Model mit Dateirechten im Einsatz (Umgehung moeglich)"
        category    = "exposure"
        severity    = "low"
        confidence  = "medium"
        cve         = "CVE-2026-143946, CVE-2026-123873"
        note        = "Fuer package.json, Dockerfile, systemd-Units und Startskripte"
    strings:
        $node = /\bnode\b/ ascii nocase
        $perm = /--(experimental-)?permission\b/ ascii
        $fs   = /--allow-fs-(read|write)\b/ ascii
    condition:
        filesize < 1MB and all of them
}
