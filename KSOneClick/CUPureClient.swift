import Foundation

final class CUPureClient {
    private static let cuKey = "ec5306e0dca0a1681931827021344769"
    private static let cuPKCS1 = "MIGJAoGBAJVzV5yOlzmTtORpsX3fmJA40NnT8TldY9W/0USwjn1dNFbT4EIwrUw4NFJYy8cWs8yH1mKWdGvupe4AoIETKdASCGakhW8xiEW7jwUAj1sp+QjmUq5Ar61zhfT7NNs2ul502gpcrgLt0ONMRMEfqmvBYT2PlawB/SBuNRsizcXHAgMBAAE="
    private static let cuQC = "https://msv6.wosms.cn/unicomAuth/android/v3.0/qc"
    private static let cuAuth = "https://auth.wosms.cn/unicomAuth/callback/v3.0/cu"
    private static let certMD5 = "0f:93:8c:4f:09:95:a8:3c:9b:f3:1f:0c:64:32:25:89"
    private static let package = "com.smile.gifmaker"
    private static let sdkVersion = "6.1.1AR002B1106"
    private static let ua = "Mozilla/5.0 (Linux; U; Android %s) AppleWebKit/533.1 (KHTML, like Gecko) Version/4.0 %sSafari/533.1"

    private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
        func urlSession(
            _ session: URLSession,
            task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            completionHandler(nil)
        }
    }

    func requestAccessCode() async throws -> CarrierAuthResult {
        let sess = KSCrypto.randomHex(16)
        let key = Data(sess.prefix(16).utf8)
        let iv = Data(sess.suffix(16).utf8)
        let ts = "\(Int(Date().timeIntervalSince1970 * 1000))"
        let cellParts = DeviceNetwork.cellularIPList().split(separator: ",").map(String.init)
        let v4 = cellParts.first(where: { $0.contains(".") && !$0.contains(":") }) ?? ""
        let v6parts = cellParts.filter { $0.contains(":") && !$0.lowercased().hasPrefix("fe80") }
        var seenPrefix = Set<String>()
        var pickedV6: [String] = []
        for a in v6parts {
            let p = a.split(separator: ":").prefix(2).joined(separator: ":")
            if seenPrefix.contains(p) { continue }
            seenPrefix.insert(p)
            pickedV6.append(a)
            if pickedV6.count == 2 { break }
        }
        let v6 = pickedV6.joined(separator: "-")
        let privData = (try? JSONSerialization.data(withJSONObject: ["privateIp": v4, "privateIp_v6": v6])) ?? Data("{}".utf8)
        let pi = try KSCrypto.aesCBC(true, data: privData, key: key, iv: iv).base64EncodedString()
        let sk = try KSCrypto.rsaPKCS1Encrypt(Data(sess.utf8), pkcs1Base64: Self.cuPKCS1).base64EncodedString()
        let signSource = Self.certMD5 + Self.cuKey + "2.1" + "json" + "0" + Self.package + pi + Self.sdkVersion + sk + ts
        let sg = KSCrypto.sha256Hex(signSource, uppercase: false)
        var comps = URLComponents(string: Self.cuQC)!
        comps.queryItems = [
            URLQueryItem(name: "androidMd5", value: Self.certMD5),
            URLQueryItem(name: "apiKey", value: Self.cuKey),
            URLQueryItem(name: "apiVersion", value: "2.1"),
            URLQueryItem(name: "format", value: "json"),
            URLQueryItem(name: "operator", value: "0"),
            URLQueryItem(name: "packName", value: Self.package),
            URLQueryItem(name: "privateIp", value: pi),
            URLQueryItem(name: "sdkVersion", value: Self.sdkVersion),
            URLQueryItem(name: "secretKey", value: sk),
            URLQueryItem(name: "sign", value: sg),
            URLQueryItem(name: "timeStamp", value: ts),
        ]
        guard let qcURL = comps.url else {
            throw NSError(domain: "CU", code: 1, userInfo: [NSLocalizedDescriptionKey: "bad qc url"])
        }
        let (qcData, qcResp) = try await Self.getNoRedirect(qcURL)
        if qcResp.statusCode == 200,
           let text = String(data: qcData, encoding: .utf8),
           let obj = KSCrypto.jsonpObject(text) {
            let code = KSCrypto.intString(obj["code"])
            if code == "100", let data = obj["data"] as? String, !data.isEmpty {
                return try Self.decryptResult(data: data, key: key, iv: iv)
            }
            if !code.isEmpty {
                throw NSError(domain: "CU", code: 2, userInfo: [NSLocalizedDescriptionKey: "CU qc code=\(code) msg=\((obj["msg"] as? String) ?? "")"])
            }
        }
        guard let loc = qcResp.value(forHTTPHeaderField: "Location"), !loc.isEmpty else {
            throw NSError(domain: "CU", code: 2, userInfo: [NSLocalizedDescriptionKey: "CU qc no Location (status \(qcResp.statusCode))"])
        }
        let location: String
        if loc.hasPrefix("http://") || loc.hasPrefix("https://") {
            location = loc
        } else {
            location = URL(string: loc, relativeTo: qcURL)?.absoluteURL.absoluteString ?? loc
        }
        var seq = ""
        if let ret = URLComponents(string: location)?.queryItems?.first(where: { $0.name == "ret_url" })?.value,
           let raw = Data(base64Encoded: ret),
           let decoded = String(data: raw, encoding: .utf8),
           let r = decoded.range(of: "seq=[0-9a-fA-F]+", options: .regularExpression) {
            seq = String(decoded[r]).replacingOccurrences(of: "seq=", with: "")
        }
        guard !seq.isEmpty else {
            throw NSError(domain: "CU", code: 3, userInfo: [NSLocalizedDescriptionKey: "CU qc no seq"])
        }
        let enrich = location + (location.contains("?") ? "&" : "?") + "callback=cb&t=\(ts)"
        guard let enrichURL = URL(string: enrich) else {
            throw NSError(domain: "CU", code: 4, userInfo: [NSLocalizedDescriptionKey: "bad enrich url"])
        }
        let headers = [
            "User-Agent": Self.ua,
            "Accept": "*/*",
            "Accept-Language": "zh-CN,zh;q=0.9",
            "Referer": "https://enrichgw.10010.com/",
        ]
        let ej = try await Self.getJSON(enrichURL, headers: headers)
        let code = KSCrypto.intString(ej["code"])
        if code == "100", let data = ej["data"] as? String, !data.isEmpty {
            return try Self.decryptResult(data: data, key: key, iv: iv)
        }
        guard !code.isEmpty else {
            throw NSError(domain: "CU", code: 5, userInfo: [NSLocalizedDescriptionKey: "CU enrich no code"])
        }
        var authComps = URLComponents(string: Self.cuAuth)!
        authComps.queryItems = [
            URLQueryItem(name: "seq", value: seq),
            URLQueryItem(name: "code", value: code),
            URLQueryItem(name: "province", value: "1"),
        ]
        guard let authURL = authComps.url else {
            throw NSError(domain: "CU", code: 6, userInfo: [NSLocalizedDescriptionKey: "bad auth url"])
        }
        let ja = try await Self.getJSON(authURL, headers: ["User-Agent": Self.ua])
        let acode = KSCrypto.intString(ja["code"])
        guard acode == "100", let data = ja["data"] as? String, !data.isEmpty else {
            throw NSError(domain: "CU", code: 7, userInfo: [NSLocalizedDescriptionKey: "CU auth code=\(acode) msg=\((ja["msg"] as? String) ?? "")"])
        }
        return try Self.decryptResult(data: data, key: key, iv: iv)
    }

    private static func getNoRedirect(_ url: URL) async throws -> (Data, HTTPURLResponse) {
        let delegate = NoRedirectDelegate()
        let session = URLSession(configuration: .ephemeral, delegate: delegate, delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        var req = URLRequest(url: url)
        req.timeoutInterval = 20
        req.setValue(ua, forHTTPHeaderField: "User-Agent")
        req.setValue("android", forHTTPHeaderField: "os")
        req.setValue("2", forHTTPHeaderField: "netType")
        req.setValue("close", forHTTPHeaderField: "Connection")
        req.setValue("*/*", forHTTPHeaderField: "Accept")
        return try await withCheckedThrowingContinuation { cont in
            session.dataTask(with: req) { data, response, error in
                if let error = error {
                    cont.resume(throwing: error)
                    return
                }
                guard let http = response as? HTTPURLResponse else {
                    cont.resume(throwing: NSError(domain: "CU", code: 8, userInfo: [NSLocalizedDescriptionKey: "no http response"]))
                    return
                }
                cont.resume(returning: (data ?? Data(), http))
            }.resume()
        }
    }

    private static func getJSON(_ url: URL, headers: [String: String]) async throws -> [String: Any] {
        var req = URLRequest(url: url)
        req.timeoutInterval = 20
        for (k, v) in headers { req.setValue(v, forHTTPHeaderField: k) }
        let (data, response) = try await URLSession.shared.data(for: req)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200 else {
            throw NSError(domain: "CU", code: 9, userInfo: [NSLocalizedDescriptionKey: "HTTP error"])
        }
        let text = String(data: data, encoding: .utf8) ?? ""
        guard let obj = KSCrypto.jsonpObject(text) else {
            throw NSError(domain: "CU", code: 10, userInfo: [NSLocalizedDescriptionKey: "response parse failed"])
        }
        return obj
    }

    private static func decryptResult(data: String, key: Data, iv: Data) throws -> CarrierAuthResult {
        guard let raw = Data(base64Encoded: data),
              let dec = try? KSCrypto.aesCBC(false, data: raw, key: key, iv: iv) else {
            throw NSError(domain: "CU", code: 11, userInfo: [NSLocalizedDescriptionKey: "CU data decrypt failed"])
        }
        guard let obj = (try? JSONSerialization.jsonObject(with: dec)) as? [String: Any] else {
            throw NSError(domain: "CU", code: 12, userInfo: [NSLocalizedDescriptionKey: "CU data is not JSON"])
        }
        let ac = (obj["accessCode"] as? String) ?? (obj["accessToken"] as? String) ?? ""
        let phone = (obj["fakeMobile"] as? String) ?? (obj["number"] as? String) ?? ""
        guard !ac.isEmpty else {
            throw NSError(domain: "CU", code: 13, userInfo: [NSLocalizedDescriptionKey: "CU no accessCode"])
        }
        return CarrierAuthResult(token: ac, phone: phone)
    }
}
