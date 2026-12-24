import Foundation
import Security
import CryptoKit
import Darwin

struct CMCCAuthResult {
    let token: String
    let securityPhone: String
    let scrip: String
    let resultCode: String
}

enum CMCCError: LocalizedError {
    case crypto(String)
    case http(String)
    case response(String, String)
    case decoding(String)

    var errorDescription: String? {
        switch self {
        case .crypto(let s): return "crypto: \(s)"
        case .http(let s): return "http: \(s)"
        case .response(let code, let desc): return "CMCC \(code) \(desc)"
        case .decoding(let s): return "decoding: \(s)"
        }
    }
}

final class CMCCPureClient {
    private let store = CMCCStateStore()

    private static let appId = "300011862436"
    private static let appKey = "28730CF1DD85D2288ECDBD1C24539773"
    private static let appSign = "0F938C4F0995A83C9BF31F0C64322589"
    private static let appPackage = "com.smile.gifmaker"
    private static let sdkVersion = "quick_login_android_9.5.5.6"
    private static let endpoint = "https://rcs.cmpassport.com/unisdk/rs/scripAndTokenForHttps"
    private static let rsaPKCS1Base64 = "MIGJAoGBAM0UZ0SlDV3xw+p6S+8QNDIEacgrC+Nf2jc6aeepYwZsiIVgilzbVB4btqqLO5Z1eWBLkz2uy0N8dB8b8Bo8SUntiLEEJq7iF1XAWlGZv00i6pq8N4co/0Eo9nTVFrn/rro0YoGqaRFF6veUEJ7oQo1RzZT8NmDpT9DcJM+I5G3/AgMBAAE="

    private struct HRequest {
        let fields: [String: String]

        var string: String {
            let keys = [
                "a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l",
                "m", "n", "o", "p", "q", "r", "", "s", "t", "u", "v", "y", "z", "w", "x",
            ]
            return keys.map { $0.isEmpty ? "" : (fields[$0] ?? "") }.joined(separator: "&")
        }

        var json: [String: Any] {
            return [
                "ver": fields["a"] ?? "",
                "sdkver": fields["b"] ?? "",
                "appid": fields["c"] ?? "",
                "imsi": fields["d"] ?? "",
                "operatortype": fields["e"] ?? "",
                "networktype": fields["f"] ?? "",
                "mobilebrand": fields["g"] ?? "",
                "mobilemodel": fields["h"] ?? "",
                "mobilesystem": fields["i"] ?? "",
                "clienttype": fields["j"] ?? "",
                "interfacever": fields["k"] ?? "",
                "expandparams": fields["l"] ?? "",
                "msgid": fields["m"] ?? "",
                "timestamp": fields["n"] ?? "",
                "subimsi": fields["o"] ?? "",
                "sign": fields["p"] ?? "",
                "apppackage": fields["q"] ?? "",
                "appsign": fields["r"] ?? "",
                "ipv4_list": fields["s"] ?? "",
                "ipv6_list": fields["t"] ?? "",
                "sdkType": fields["u"] ?? "",
                "tempPDR": fields["v"] ?? "",
                "scrip": fields["y"] ?? "",
                "userCapaid": fields["z"] ?? "",
                "funcType": fields["w"] ?? "",
                "socketip": fields["x"] ?? "",
            ]
        }
    }

    private struct CellularInfo {
        let ipv4: [String]
        let ipv6: [String]
    }

    func requestToken() async throws -> CMCCAuthResult {
        KSDevLog.shared.log("cmcc_state", [
            "aid": store.aid ?? "",
            "scripLen": (store.scrip ?? "").count,
        ])
        if let scrip = store.scrip, !scrip.isEmpty {
            do {
                return try await cacheRequest(aid: store.ensureAID(), scrip: scrip)
            } catch CMCCError.response(let code, _) where code == "103902" || code == "105313" || code == "103111" {
                store.reset()
            }
        }
        do {
            return try await normalRequest(aid: store.ensureAID())
        } catch CMCCError.response(let code, let desc) where code == "103111" || code == "105313" || code == "103902" {
            store.reset()
            throw CMCCError.response(code, desc)
        }
    }

    private func normalRequest(aid: String) async throws -> CMCCAuthResult {
        let cellular = Self.cellularInfo()
        let h = Self.makeH(
            aid: aid, scrip: "", cellular: cellular,
            includeIPs: true, networkType: "1"
        )
        let key = Self.randomBytes(16)
        let iv = Self.randomBytes(16)
        let encrypted = try Self.rsaEncryptHex(key)
        let reqdata = try Self.aesCrypt(
            operation: CCOperation(kCCEncrypt),
            data: Data(h.string.utf8),
            key: key,
            iv: iv
        ).base64EncodedString()
        let body: [String: Any] = [
            "encrypted": encrypted,
            "encryptedIV": iv.base64EncodedString(),
            "reqdata": reqdata,
        ]
        KSDevLog.shared.log("cmcc_req", [
            "aid": aid,
            "h": h.string,
            "encryptedLen": encrypted.count,
            "reqdataLen": reqdata.count,
            "ipv4": cellular.ipv4.joined(separator: ","),
            "ipv6": cellular.ipv6.joined(separator: ","),
            "defendEOF": "1",
        ])
        let obj = try await Self.post(json: body, headers: Self.headers(defendEOF: "1"))
        let code = Self.resultCode(obj)
        KSDevLog.shared.log("cmcc_resp", [
            "resultCode": code,
            "desc": (obj["desc"] as? String) ?? "",
            "keys": Array(obj.keys),
            "resultdataLen": ((obj["resultdata"] as? String) ?? "").count,
        ])
        guard code == "103000" else {
            throw CMCCError.response(code, (obj["desc"] as? String) ?? "")
        }
        var inner: [String: Any] = obj
        if let rd = obj["resultdata"] as? String, !rd.isEmpty {
            // CMCC returns base64 with embedded spaces/line breaks; Swift's
            // Data(base64Encoded:) rejects them (rawLen = -1). Strip whitespace.
            let b64 = rd.replacingOccurrences(of: "\\s+", with: "", options: .regularExpression)
            let raw = Data(base64Encoded: b64)
            KSDevLog.shared.log("cmcc_resultdata", [
                "len": rd.count,
                "rawLen": raw?.count ?? -1,
                "prefix": String(rd.prefix(80)),
            ])
            var decodedObj: [String: Any]?
            if let raw = raw {
                do {
                    let dec = try Self.aesCrypt(
                        operation: CCOperation(kCCDecrypt),
                        data: raw,
                        key: key,
                        iv: iv
                    )
                    KSDevLog.shared.log("cmcc_decrypted", [
                        "len": dec.count,
                        "prefix": String(data: dec.prefix(120), encoding: .utf8) ?? "",
                    ])
                    if let j = (try? JSONSerialization.jsonObject(with: dec)) as? [String: Any] {
                        decodedObj = j
                    }
                } catch {
                    KSDevLog.shared.log("cmcc_decrypt_err", ["error": error.localizedDescription])
                }
                if decodedObj == nil,
                   let j = (try? JSONSerialization.jsonObject(with: raw)) as? [String: Any] {
                    decodedObj = j
                }
            }
            if decodedObj == nil,
               let j = (try? JSONSerialization.jsonObject(with: Data(rd.utf8))) as? [String: Any] {
                decodedObj = j
            }
            guard let j = decodedObj else {
                throw CMCCError.decoding("resultdata decode failed len=\(rd.count)")
            }
            inner = j
        }
        let token = (inner["token"] as? String) ?? ""
        let scrip = (inner["phonescrip"] as? String) ?? ""
        let phone = (inner["securityphone"] as? String) ?? ""
        guard !token.isEmpty else {
            throw CMCCError.decoding("no token in normal response")
        }
        store.scrip = scrip
        if !phone.isEmpty { store.securityPhone = phone }
        return CMCCAuthResult(
            token: token, securityPhone: phone, scrip: scrip, resultCode: code
        )
    }

    private func cacheRequest(aid: String, scrip: String) async throws -> CMCCAuthResult {
        let cellular = Self.cellularInfo()
        let h = Self.makeH(
            aid: aid, scrip: scrip, cellular: cellular,
            includeIPs: false, networkType: "1"
        )
        KSDevLog.shared.log("cmcc_cache_req", [
            "aid": aid,
            "scripLen": scrip.count,
            "h": h.string,
        ])
        let obj = try await Self.post(json: h.json, headers: Self.headers(defendEOF: "0"))
        let code = Self.resultCode(obj)
        KSDevLog.shared.log("cmcc_cache_resp", [
            "resultCode": code,
            "desc": (obj["desc"] as? String) ?? "",
        ])
        guard code == "103000" else {
            throw CMCCError.response(code, (obj["desc"] as? String) ?? "")
        }
        let token = (obj["token"] as? String) ?? ""
        let newScrip = (obj["phonescrip"] as? String) ?? scrip
        let phone = (obj["securityphone"] as? String) ?? store.securityPhone ?? ""
        guard !token.isEmpty else {
            throw CMCCError.decoding("no token in cache response")
        }
        store.scrip = newScrip
        if !phone.isEmpty { store.securityPhone = phone }
        return CMCCAuthResult(
            token: token, securityPhone: phone, scrip: newScrip, resultCode: code
        )
    }

    private static func makeH(
        aid: String,
        scrip: String,
        cellular: CellularInfo,
        includeIPs: Bool,
        networkType: String
    ) -> HRequest {
        let ipv4 = includeIPs ? cellular.ipv4.joined(separator: ",") : ""
        let ipv6 = includeIPs ? cellular.ipv6.joined(separator: ",") : ""
        var h: [String: String] = [
            "a": "1.0",
            "b": sdkVersion,
            "c": appId,
            "d": "",
            "e": "1",
            "f": networkType,
            "g": javaEncode("Xiaomi"),
            "h": javaEncode("MI 9"),
            "i": javaEncode("android11"),
            "j": "0",
            "k": "3.0",
            "l": "",
            "m": UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            "n": timestamp(),
            "o": "",
            "p": "",
            "q": appPackage,
            "r": appSign,
            "s": ipv4,
            "t": ipv6,
            "u": "002",
            "v": aid,
            "w": "authz",
            "x": "",
            "y": scrip,
            "z": "200",
        ]
        // h.a_(appkey): b+c+d+e+f+g+h+i+j+m+n + appkey + o+q+r+s+t+u+v+y+z+w+x
        let source = [
            h["b"]!, h["c"]!, h["d"]!, h["e"]!, h["f"]!, h["g"]!, h["h"]!, h["i"]!, h["j"]!,
            h["m"]!, h["n"]!, appKey, h["o"]!, h["q"]!, h["r"]!, h["s"]!, h["t"]!, h["u"]!,
            h["v"]!, h["y"]!, h["z"]!, h["w"]!, h["x"]!,
        ].joined()
        h["p"] = md5Hex(source)
        return HRequest(fields: h)
    }

    private static func headers(defendEOF: String) -> [String: String] {
        return [
            "sdkVersion": sdkVersion,
            "Content-Type": "application/json",
            "CMCC-EncryptType": "STD",
            "traceId": UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased(),
            "appid": appId,
            "connection": "Keep-Alive",
            "defendEOF": defendEOF,
            "interfaceVersion": "3.0",
        ]
    }

    private static func post(json: [String: Any], headers: [String: String]) async throws -> [String: Any] {
        guard let url = URL(string: endpoint) else { throw CMCCError.http("bad url") }
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.timeoutInterval = 20
        req.httpBody = try JSONSerialization.data(withJSONObject: json, options: [])
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw CMCCError.http("no http response")
        }
        guard http.statusCode == 200 else {
            throw CMCCError.http("HTTP \(http.statusCode)")
        }
        guard let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            KSDevLog.shared.log("cmcc_nonjson", [
                "status": http.statusCode,
                "body": String((String(data: data, encoding: .utf8) ?? "").prefix(500)),
            ])
            throw CMCCError.decoding("response is not object")
        }
        return obj
    }

    private static func resultCode(_ obj: [String: Any]) -> String {
        return (obj["resultCode"] as? String) ?? (obj["resultcode"] as? String) ?? ""
    }

    private static func timestamp() -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.timeZone = .current
        f.dateFormat = "yyyyMMddHHmmssSSS"
        return f.string(from: Date())
    }

    private static func javaEncode(_ s: String) -> String {
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._*")
        let encoded = s.addingPercentEncoding(withAllowedCharacters: allowed) ?? s
        return encoded.replacingOccurrences(of: "%20", with: "+")
    }

    private static func md5Hex(_ s: String) -> String {
        let digest = Insecure.MD5.hash(data: Data(s.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private static func randomBytes(_ count: Int) -> Data {
        var data = Data(count: count)
        _ = data.withUnsafeMutableBytes { ptr in
            SecRandomCopyBytes(kSecRandomDefault, count, ptr.baseAddress!)
        }
        return data
    }

    private static func rsaEncryptHex(_ data: Data) throws -> String {
        guard let keyData = Data(base64Encoded: rsaPKCS1Base64) else {
            throw CMCCError.crypto("rsa key base64")
        }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 1024,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(keyData as CFData, attrs as CFDictionary, &error) else {
            throw CMCCError.crypto("rsa public key")
        }
        guard let cipher = SecKeyCreateEncryptedData(
            key, .rsaEncryptionOAEPSHA256, data as CFData, &error
        ) as Data? else {
            throw CMCCError.crypto("rsa encrypt")
        }
        return cipher.map { String(format: "%02X", $0) }.joined()
    }

    private static func aesCrypt(
        operation: CCOperation,
        data: Data,
        key: Data,
        iv: Data
    ) throws -> Data {
        var out = Data(count: data.count + kCCBlockSizeAES128)
        var outLen = 0
        let status = out.withUnsafeMutableBytes { (outPtr: UnsafeMutableRawBufferPointer) -> CCCryptorStatus in
            data.withUnsafeBytes { (inPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                key.withUnsafeBytes { (keyPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                    iv.withUnsafeBytes { (ivPtr: UnsafeRawBufferPointer) -> CCCryptorStatus in
                        CCCrypt(
                            operation,
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionPKCS7Padding),
                            keyPtr.baseAddress,
                            key.count,
                            ivPtr.baseAddress,
                            inPtr.baseAddress,
                            data.count,
                            outPtr.baseAddress,
                            outPtr.count,
                            &outLen
                        )
                    }
                }
            }
        }
        guard status == kCCSuccess else {
            throw CMCCError.crypto("aes status \(status)")
        }
        return Data(out.prefix(outLen))
    }

    private static func cellularInfo() -> CellularInfo {
        var v4: [String] = []
        var v6: [String] = []
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr else {
            return CellularInfo(ipv4: [], ipv6: [])
        }
        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let p = ptr {
            defer { ptr = p.pointee.ifa_next }
            let ifa = p.pointee
            guard let namePtr = ifa.ifa_name else { continue }
            let name = String(cString: namePtr)
            guard name.hasPrefix("pdp_ip") else { continue }
            guard let addr = ifa.ifa_addr else { continue }
            let family = Int32(addr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let rc = host.withUnsafeMutableBufferPointer { buf -> Int32 in
                return getnameinfo(
                    addr,
                    socklen_t(addr.pointee.sa_len),
                    buf.baseAddress,
                    socklen_t(buf.count),
                    nil,
                    0,
                    NI_NUMERICHOST
                )
            }
            if rc == 0 {
                let s = String(cString: host)
                if family == AF_INET {
                    v4.append(s)
                } else if !s.lowercased().hasPrefix("fe80") {
                    v6.append(s)
                }
            }
        }
        freeifaddrs(ifaddr)
        return CellularInfo(ipv4: v4, ipv6: v6)
    }
}
